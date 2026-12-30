//! Nearby sharing networking for the app: mDNS browsing/announcing on a
//! background UDP multicast socket, and a TCP receiver with a user
//! accept prompt. Protocol packets/framing come from
//! `crabby_core::nearby`; this module owns sockets, threads and channels.
//! Everything degrades gracefully with no network: errors are reported
//! as status text, never panics.

use crabby_core::nearby::{
    decode_header, decode_packet, encode_announcement, encode_discovery_query, generate_pin,
    receive_files, responder_handshake_guarded, DeviceIdentity, DnsPacket, LocalIdentity,
    PairingInfo, PinGuard, RecordData, TransferControl, TransferHeader, TrustAssessment,
    TrustStore, FRAME_HEADER, FRAME_REJECT,
};
use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub(crate) const MDNS_PORT: u16 = 5353;

#[derive(Clone, Debug)]
pub(crate) struct DiscoveredDevice {
    pub name: String,
    pub platform: String,
    pub id_hex: String,
    pub fingerprint: String,
    pub addr: SocketAddr,
    pub last_seen: Instant,
}

pub(crate) enum DiscoveryEvent {
    Device(DiscoveredDevice),
    Error(String),
}

/// What the receiver thread is currently announcing (set while receiver
/// mode is on, cleared when it stops).
#[derive(Clone)]
struct Announce {
    identity: DeviceIdentity,
    host: String,
    port: u16,
    addr: Option<Ipv4Addr>,
}

/// A transfer currently sending or receiving, for the progress UI.
#[derive(Clone)]
pub(crate) struct ActiveTransfer {
    pub control: Arc<TransferControl>,
    pub label: String,
    pub receiving: bool,
}

pub(crate) struct NearbyNet {
    pub identity: LocalIdentity,
    pub devices: Vec<DiscoveredDevice>,
    pub discovery_error: Option<String>,
    discovery_rx: Option<Receiver<DiscoveryEvent>>,
    announce: Arc<Mutex<Option<Announce>>>,
    pub receiver: Option<ReceiverState>,
    pub incoming: Option<IncomingPrompt>,
    announce_enabled: bool,
    /// Pinned trusted devices (TOFU), shared with the receiver thread
    /// and the settings UI.
    pub trust: Arc<Mutex<TrustStore>>,
    /// Currently receiving transfer, if any (set by the receiver thread).
    pub receiving: Arc<Mutex<Option<ActiveTransfer>>>,
    /// Where auto-accepted transfers land (kept current by the UI:
    /// configured receive folder, else the current folder).
    receive_dest: Arc<Mutex<Option<PathBuf>>>,
}

pub(crate) struct ReceiverState {
    pub pin: String,
    /// QR pairing token (rotates with the PIN; the QR carries this,
    /// not the PIN).
    pub token: String,
    pub port: u16,
    stop: Arc<AtomicBool>,
    events: Receiver<ReceiverEvent>,
}

pub(crate) enum ReceiverEvent {
    Incoming(IncomingPrompt),
    Finished(String),
    /// PIN/token rotated (expiry or elapsed lockout): refresh the
    /// displayed PIN and QR.
    PinRotated {
        pin: String,
        token: String,
    },
}

pub(crate) struct IncomingPrompt {
    pub sender_name: String,
    pub sender_platform: String,
    pub sender_fingerprint: String,
    /// Authenticated sender identity; pinned into the trust store if
    /// the user accepts (trust on first use).
    pub sender_identity: DeviceIdentity,
    pub trust: TrustAssessment,
    pub files: Vec<(String, u64)>,
    pub total_bytes: u64,
    pub pin_ok: bool,
    reply: Sender<Option<PathBuf>>,
}

impl IncomingPrompt {
    pub fn answer(self, dest: Option<PathBuf>) {
        let _ = self.reply.send(dest);
    }
}

fn display_name(device_name: &str) -> String {
    let name = device_name.trim();
    if name.is_empty() {
        format!("CrabbyFiles ({})", host_name())
    } else {
        name.to_string()
    }
}

fn host_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "crabbyfiles".to_string())
}

/// Debug/screenshot hook: CRABBY_NEARBY_FAKE_DEVICE="Name|platform|ip:port|fp"
/// seeds a discovered device (UDP multicast is unavailable in some VMs).
fn fake_device() -> Option<DiscoveredDevice> {
    let spec = std::env::var("CRABBY_NEARBY_FAKE_DEVICE").ok()?;
    let parts: Vec<&str> = spec.split('|').collect();
    if parts.len() != 4 {
        return None;
    }
    Some(DiscoveredDevice {
        name: parts[0].to_string(),
        platform: parts[1].to_string(),
        id_hex: "fake-device".to_string(),
        fingerprint: parts[3].to_string(),
        addr: parts[2].parse().ok()?,
        last_seen: Instant::now(),
    })
}

impl NearbyNet {
    pub fn new(device_name: &str, announce_enabled: bool) -> Self {
        // Persisted static key: the device fingerprint stays stable across
        // restarts so peers can recognize this machine. The identity
        // file lives in the config dir (portable-aware).
        let name = display_name(device_name);
        let identity_path = crate::settings::identity_path();
        let identity = LocalIdentity::load_or_create(&name, &identity_path)
            .unwrap_or_else(|_| LocalIdentity::generate(&name).expect("OS randomness"));
        let announce = Arc::new(Mutex::new(None));
        let (rx, error) = if std::env::var_os("CRABBY_NEARBY_DISABLE").is_some() {
            (None, Some(crate::i18n::t("nearby.discovery_disabled")))
        } else {
            match spawn_discovery(identity.device.id_hex(), announce.clone()) {
                Ok(rx) => (Some(rx), None),
                Err(e) => (None, Some(e)),
            }
        };
        let trust = Arc::new(Mutex::new(
            TrustStore::load(&crate::settings::trust_path()).unwrap_or_default(),
        ));
        Self {
            identity,
            devices: fake_device().into_iter().collect(),
            discovery_error: error,
            discovery_rx: rx,
            announce,
            receiver: None,
            incoming: None,
            announce_enabled,
            trust,
            receiving: Arc::new(Mutex::new(None)),
            receive_dest: Arc::new(Mutex::new(None)),
        }
    }

    /// Settings: rename this device (announcements + handshake name).
    pub fn set_device_name(&mut self, device_name: &str) {
        let name = display_name(device_name);
        if self.identity.device.name != name {
            self.identity.device.name = name;
            self.refresh_announce();
        }
    }

    /// Settings: visibility. When disabled, stop announcing on the
    /// LAN (receiver still listens; manual address + PIN still work).
    pub fn set_announce_enabled(&mut self, enabled: bool) {
        if self.announce_enabled != enabled {
            self.announce_enabled = enabled;
            self.refresh_announce();
        }
    }

    fn refresh_announce(&mut self) {
        let mut slot = self.announce.lock().unwrap();
        match (&mut *slot, self.announce_enabled) {
            (Some(a), true) => a.identity = self.identity.device.clone(),
            (Some(_), false) => *slot = None,
            (None, true) => {
                if let Some(receiver) = &self.receiver {
                    *slot = Some(Announce {
                        identity: self.identity.device.clone(),
                        host: host_name(),
                        port: receiver.port,
                        addr: local_ipv4(),
                    });
                }
            }
            (None, false) => {}
        }
    }

    /// Drain discovery + receiver channels. Returns true if UI state
    /// changed (redraw). `on_finished` receives receiver result text.
    pub fn poll(&mut self, mut on_finished: impl FnMut(String)) -> bool {
        let mut changed = false;
        if let Some(rx) = &self.discovery_rx {
            while let Ok(event) = rx.try_recv() {
                changed = true;
                match event {
                    DiscoveryEvent::Device(dev) => {
                        if let Some(existing) =
                            self.devices.iter_mut().find(|d| d.id_hex == dev.id_hex)
                        {
                            *existing = dev;
                        } else {
                            self.devices.push(dev);
                        }
                        self.discovery_error = None;
                    }
                    DiscoveryEvent::Error(e) => self.discovery_error = Some(e),
                }
            }
        }
        // Prune stale devices (announcements repeat every few seconds).
        let before = self.devices.len();
        self.devices.retain(|d| {
            d.id_hex == "fake-device" || d.last_seen.elapsed() < Duration::from_secs(45)
        });
        changed |= self.devices.len() != before;

        // Collect first: PinRotated mutates self.receiver.
        let mut events = Vec::new();
        if let Some(receiver) = &self.receiver {
            while let Ok(event) = receiver.events.try_recv() {
                events.push(event);
            }
        }
        for event in events {
            changed = true;
            match event {
                ReceiverEvent::Incoming(prompt) => self.incoming = Some(prompt),
                ReceiverEvent::Finished(msg) => on_finished(msg),
                ReceiverEvent::PinRotated { pin, token } => {
                    if let Some(receiver) = &mut self.receiver {
                        receiver.pin = pin.clone();
                        receiver.token = token;
                    }
                    on_finished(crate::i18n::tf("nearby.pin_rotated", &[("pin", &pin)]));
                }
            }
        }
        changed
    }

    /// UI keeps this current so trusted auto-accept knows where to save.
    pub fn set_receive_dest(&self, dest: Option<PathBuf>) {
        *self.receive_dest.lock().unwrap() = dest;
    }

    pub fn assess_discovered(&self, dev: &DiscoveredDevice) -> TrustAssessment {
        self.trust
            .lock()
            .unwrap()
            .assess_discovered(&dev.name, &dev.fingerprint)
    }

    /// Pairing-QR contents while receiving: name, key fingerprint,
    /// expiring pairing token (not the PIN) and LAN address.
    pub fn pairing_info(&self) -> Option<PairingInfo> {
        let receiver = self.receiver.as_ref()?;
        let addr = local_ipv4().map(|ip| format!("{ip}:{}", receiver.port));
        Some(PairingInfo {
            name: self.identity.device.name.clone(),
            fingerprint: self.identity.fingerprint(),
            pin: receiver.pin.clone(),
            token: Some(receiver.token.clone()),
            addr,
        })
    }

    /// Toggle receiver mode. Returns a status line for the UI.
    pub fn toggle_receiver(&mut self) -> String {
        if let Some(receiver) = self.receiver.take() {
            receiver.stop.store(true, Ordering::Relaxed);
            *self.announce.lock().unwrap() = None;
            self.incoming = None;
            return crate::i18n::t("nearby.receiver_off");
        }
        let pin = std::env::var("CRABBY_NEARBY_PIN").unwrap_or_else(|_| generate_pin());
        let bind_port: u16 = std::env::var("CRABBY_NEARBY_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let listener = match TcpListener::bind(("0.0.0.0", bind_port)) {
            Ok(l) => l,
            Err(e) => {
                return crate::i18n::tf("nearby.receiver_failed", &[("error", &e.to_string())])
            }
        };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        if listener.set_nonblocking(true).is_err() {
            return crate::i18n::t("nearby.receiver_failed_plain");
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = channel::<ReceiverEvent>();
        let thread_stop = stop.clone();
        // Core PIN lifecycle: 10-minute expiry, 5-failure lockout,
        // rotation afterwards (see crabby_core::nearby::PinGuard).
        let guard = Arc::new(Mutex::new(PinGuard::new(pin.clone())));
        let token = guard.lock().unwrap().token().to_string();
        let thread_guard = guard.clone();
        let thread_identity = self.identity.clone();
        let thread_trust = self.trust.clone();
        let thread_receiving = self.receiving.clone();
        let thread_dest = self.receive_dest.clone();
        std::thread::spawn(move || {
            receiver_loop(
                listener,
                thread_identity,
                thread_guard,
                thread_stop,
                tx,
                thread_trust,
                thread_receiving,
                thread_dest,
            )
        });
        if self.announce_enabled {
            *self.announce.lock().unwrap() = Some(Announce {
                identity: self.identity.device.clone(),
                host: host_name(),
                port,
                addr: local_ipv4(),
            });
        }
        self.receiver = Some(ReceiverState {
            pin: pin.clone(),
            token,
            port,
            stop,
            events: rx,
        });
        crate::i18n::tf(
            "nearby.receiver_on",
            &[("port", &crate::i18n::fmt_int(port as i64)), ("pin", &pin)],
        )
    }
}

fn local_ipv4() -> Option<Ipv4Addr> {
    // Connecting a UDP socket picks the outbound interface without sending.
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((MDNS_ADDR, MDNS_PORT)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

fn spawn_discovery(
    own_id_hex: String,
    announce: Arc<Mutex<Option<Announce>>>,
) -> Result<Receiver<DiscoveryEvent>, String> {
    // Prefer the mDNS port so we hear queries/responses addressed to the
    // group; fall back to an ephemeral port (multicast responses still
    // reach us through group membership) if another responder owns it.
    let socket = UdpSocket::bind(("0.0.0.0", MDNS_PORT))
        .or_else(|_| UdpSocket::bind("0.0.0.0:0"))
        .map_err(|e| crate::i18n::tf("nearby.discovery_socket", &[("error", &e.to_string())]))?;
    let mut notes = Vec::new();
    if let Err(e) = socket.join_multicast_v4(&MDNS_ADDR, &Ipv4Addr::UNSPECIFIED) {
        notes.push(crate::i18n::tf(
            "nearby.multicast_failed",
            &[("error", &e.to_string())],
        ));
    }
    let _ = socket.set_multicast_loop_v4(true);
    let _ = socket.set_multicast_ttl_v4(1);
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| crate::i18n::tf("nearby.discovery_socket", &[("error", &e.to_string())]))?;
    let (tx, rx) = channel::<DiscoveryEvent>();
    for note in notes {
        let _ = tx.send(DiscoveryEvent::Error(note));
    }
    std::thread::spawn(move || discovery_loop(socket, own_id_hex, announce, tx));
    Ok(rx)
}

fn discovery_loop(
    socket: UdpSocket,
    own_id_hex: String,
    announce: Arc<Mutex<Option<Announce>>>,
    tx: Sender<DiscoveryEvent>,
) {
    let query = encode_discovery_query();
    let mut last_query = Instant::now() - Duration::from_secs(10);
    let mut last_announce = Instant::now() - Duration::from_secs(10);
    let mut buf = [0u8; 65536];
    loop {
        if last_query.elapsed() >= Duration::from_secs(3) {
            last_query = Instant::now();
            if let Err(e) = socket.send_to(&query, (MDNS_ADDR, MDNS_PORT)) {
                let _ = tx.send(DiscoveryEvent::Error(crate::i18n::tf(
                    "nearby.discovery_query_failed",
                    &[("error", &e.to_string())],
                )));
                // No network route etc: back off but keep trying; the
                // dialog shows the error and manual entry still works.
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        }
        let current_announce = announce.lock().unwrap().clone();
        if let Some(a) = &current_announce {
            if last_announce.elapsed() >= Duration::from_secs(3) {
                last_announce = Instant::now();
                let packet = encode_announcement(&a.identity, &a.host, a.port, a.addr);
                let _ = socket.send_to(&packet, (MDNS_ADDR, MDNS_PORT));
            }
        }
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                let Ok(packet) = decode_packet(&buf[..n]) else {
                    continue;
                };
                // Answer discovery queries while receiving.
                if !packet.questions.is_empty() {
                    if let Some(a) = &current_announce {
                        let reply = encode_announcement(&a.identity, &a.host, a.port, a.addr);
                        let _ = socket.send_to(&reply, (MDNS_ADDR, MDNS_PORT));
                        let _ = socket.send_to(&reply, from);
                    }
                }
                for dev in devices_from_packet(&packet, from) {
                    if dev.id_hex != own_id_hex {
                        if tx.send(DiscoveryEvent::Device(dev)).is_err() {
                            return;
                        }
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => {
                let _ = tx.send(DiscoveryEvent::Error(crate::i18n::tf(
                    "nearby.discovery_listen",
                    &[("error", &e.to_string())],
                )));
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

/// Correlate PTR/SRV/TXT/A records in one packet into devices. The
/// sender's source IP is the fallback address when no A record is present.
pub(crate) fn devices_from_packet(packet: &DnsPacket, from: SocketAddr) -> Vec<DiscoveredDevice> {
    let records: Vec<_> = packet
        .answers
        .iter()
        .chain(packet.additionals.iter())
        .collect();
    let mut srv: HashMap<&str, (u16, &str)> = HashMap::new();
    let mut txt: HashMap<&str, &std::collections::BTreeMap<String, String>> = HashMap::new();
    let mut addrs: HashMap<&str, Ipv4Addr> = HashMap::new();
    // Duplicate PTR instances are preserved (each becomes a
    // device, as before); the companion set only answers
    // "already listed?" for the bare-SRV pass below, which a
    // hostile packet could otherwise make quadratic.
    let mut instances: Vec<&str> = Vec::new();
    let mut listed: HashSet<&str> = HashSet::new();
    for rec in &records {
        match &rec.data {
            RecordData::Ptr(instance) => {
                listed.insert(instance.as_str());
                instances.push(instance.as_str());
            }
            RecordData::Srv { port, target, .. } => {
                srv.insert(rec.name.as_str(), (*port, target.as_str()));
            }
            RecordData::Txt(map) => {
                txt.insert(rec.name.as_str(), map);
            }
            RecordData::A(ip) => {
                addrs.insert(rec.name.as_str(), *ip);
            }
            RecordData::Other(_) => {}
        }
    }
    // Also accept bare SRV+TXT announcements without a PTR.
    for name in srv.keys() {
        if listed.insert(name) {
            instances.push(name);
        }
    }
    let mut out = Vec::new();
    for instance in instances {
        let Some(&(port, target)) = srv.get(instance) else {
            continue;
        };
        let fields = txt.get(instance);
        let get = |k: &str| fields.and_then(|m| m.get(k)).cloned();
        let ip = addrs.get(target).copied().or(match from.ip() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        });
        let Some(ip) = ip else { continue };
        let fallback_name = instance
            .split('.')
            .next()
            .map(|n| n.to_string())
            .unwrap_or_else(|| crate::i18n::t("nearby.device_fallback"));
        out.push(DiscoveredDevice {
            name: get("name").unwrap_or(fallback_name),
            platform: get("platform").unwrap_or_default(),
            id_hex: get("id").unwrap_or_else(|| instance.to_string()),
            fingerprint: get("fp").unwrap_or_default(),
            addr: SocketAddr::new(IpAddr::V4(ip), port),
            last_seen: Instant::now(),
        });
    }
    out
}

// ---- receiver -------------------------------------------------------------
// The encrypted handshake (core `responder_handshake`) runs first: a wrong
// PIN (PAKE key confirmation) or a v1/v2 peer fails it before any
// file metadata arrives.
// Only then does the accept prompt appear, exactly as before.

fn receiver_loop(
    listener: TcpListener,
    identity: LocalIdentity,
    guard: Arc<Mutex<PinGuard>>,
    stop: Arc<AtomicBool>,
    tx: Sender<ReceiverEvent>,
    trust: Arc<Mutex<TrustStore>>,
    receiving: Arc<Mutex<Option<ActiveTransfer>>>,
    receive_dest: Arc<Mutex<Option<PathBuf>>>,
) {
    while !stop.load(Ordering::Relaxed) {
        // Rotate an expired PIN / elapsed lockout even while idle,
        // so the displayed PIN and QR never show a dead credential.
        {
            let mut guard = guard.lock().unwrap();
            if guard.needs_rotation(Instant::now()) {
                guard.rotate(Instant::now());
                let _ = tx.send(ReceiverEvent::PinRotated {
                    pin: guard.pin().to_string(),
                    token: guard.token().to_string(),
                });
            }
        }
        match listener.accept() {
            Ok((stream, _peer)) => {
                let msg = handle_incoming(
                    stream,
                    &identity,
                    &guard,
                    &tx,
                    &trust,
                    &receiving,
                    &receive_dest,
                );
                if tx.send(ReceiverEvent::Finished(msg)).is_err() {
                    return;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(120));
            }
            Err(e) => {
                let _ = tx.send(ReceiverEvent::Finished(crate::i18n::tf(
                    "nearby.receiver_error",
                    &[("error", &e.to_string())],
                )));
                return;
            }
        }
    }
}

/// One incoming transfer: encrypted handshake, read header, assess trust.
/// A pinned device with auto-accept enabled skips the prompt; everyone
/// else (unknown, trusted-without-auto, and especially key mismatches)
/// goes through the accept prompt with the trust state shown.
fn handle_incoming(
    stream: TcpStream,
    identity: &LocalIdentity,
    guard: &Arc<Mutex<PinGuard>>,
    tx: &Sender<ReceiverEvent>,
    trust: &Arc<Mutex<TrustStore>>,
    receiving: &Arc<Mutex<Option<ActiveTransfer>>>,
    receive_dest: &Arc<Mutex<Option<PathBuf>>>,
) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let mut channel = match responder_handshake_guarded(stream, identity, guard) {
        Ok(channel) => channel,
        Err(e) => {
            return crate::i18n::tf("nearby.rejected_handshake", &[("error", &e.to_string())])
        }
    };
    let (kind, payload) = match channel.recv_frame() {
        Ok(v) => v,
        Err(e) => return crate::i18n::tf("nearby.receive_failed", &[("error", &e.to_string())]),
    };
    if kind != FRAME_HEADER {
        return crate::i18n::t("nearby.receive_expected_header");
    }
    let header: TransferHeader = match decode_header(&payload) {
        Ok(h) => h,
        Err(e) => return crate::i18n::tf("nearby.receive_failed", &[("error", &e.to_string())]),
    };
    if header.sender.public_key != channel.remote_static() {
        let _ = channel.send_frame(FRAME_REJECT, &[]);
        return crate::i18n::t("nearby.receive_peer_mismatch");
    }
    let assessment = trust.lock().unwrap().assess(&header.sender);
    let auto_dest = match &assessment {
        TrustAssessment::Trusted { auto_accept: true } => receive_dest.lock().unwrap().clone(),
        _ => None,
    };
    let dest = if let Some(dest) = auto_dest {
        // Refresh last-seen on the pin.
        let _ = trust.lock().unwrap().trust(&header.sender, None);
        dest
    } else {
        let (reply_tx, reply_rx) = std::sync::mpsc::channel::<Option<PathBuf>>();
        let prompt = IncomingPrompt {
            sender_name: header.sender.name.clone(),
            sender_platform: header.sender.platform.clone(),
            sender_fingerprint: header.sender.fingerprint(),
            sender_identity: header.sender.clone(),
            trust: assessment.clone(),
            files: header
                .files
                .iter()
                .map(|f| (f.name.clone(), f.size))
                .collect(),
            total_bytes: header.files.iter().map(|f| f.size).sum(),
            // The handshake already proved the sender knows the PIN.
            pin_ok: true,
            reply: reply_tx,
        };
        if tx.send(ReceiverEvent::Incoming(prompt)).is_err() {
            let _ = channel.send_frame(FRAME_REJECT, &[]);
            return crate::i18n::t("nearby.receive_cancelled");
        }
        match reply_rx.recv_timeout(Duration::from_secs(300)) {
            Ok(Some(dest)) => dest,
            _ => {
                let _ = channel.send_frame(FRAME_REJECT, &[]);
                return crate::i18n::t("nearby.declined");
            }
        }
    };
    let control = Arc::new(TransferControl::new());
    *receiving.lock().unwrap() = Some(ActiveTransfer {
        control: control.clone(),
        label: crate::i18n::tf("nearby.receiving_from", &[("name", &header.sender.name)]),
        receiving: true,
    });
    let result = receive_files(&mut channel, &header, &dest, Some(control));
    *receiving.lock().unwrap() = None;
    match result {
        Ok(paths) => {
            let how = if matches!(assessment, TrustAssessment::Trusted { auto_accept: true }) {
                crate::i18n::t("nearby.auto_accepted_note")
            } else {
                String::new()
            };
            crate::i18n::tf(
                "nearby.received_into",
                &[
                    ("count", &crate::i18n::fmt_int(paths.len() as i64)),
                    ("path", &dest.display().to_string()),
                    ("note", &how),
                ],
            )
        }
        Err(e) => crate::i18n::tf("nearby.receive_failed", &[("error", &e.to_string())]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crabby_core::nearby::{encode_announcement, send_files};

    #[test]
    fn devices_extracted_from_announcement() {
        let local = LocalIdentity::generate("Roshan-PC").unwrap();
        let identity = &local.device;
        let packet = encode_announcement(
            identity,
            "roshan-pc",
            48123,
            Some(Ipv4Addr::new(192, 168, 1, 42)),
        );
        let decoded = decode_packet(&packet).unwrap();
        let from: SocketAddr = "10.0.0.9:5353".parse().unwrap();
        let devices = devices_from_packet(&decoded, from);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name, "Roshan-PC");
        assert_eq!(devices[0].addr.to_string(), "192.168.1.42:48123");
        assert_eq!(devices[0].id_hex, identity.id_hex());
        assert_eq!(devices[0].platform, std::env::consts::OS);
        assert_eq!(devices[0].fingerprint, identity.fingerprint());
    }

    #[test]
    fn receiver_accept_prompt_roundtrip() {
        let dir = std::env::temp_dir().join(format!("crabby-app-nearby-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("hello.txt");
        fs::write(&src, b"hello nearby").unwrap();
        let dest = dir.join("inbox");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = channel::<ReceiverEvent>();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let handle = std::thread::spawn(move || {
            receiver_loop(
                listener,
                receiver_id,
                Arc::new(Mutex::new(PinGuard::new("123456".to_string()))),
                thread_stop,
                tx,
                Arc::new(Mutex::new(TrustStore::in_memory())),
                Arc::new(Mutex::new(None)),
                Arc::new(Mutex::new(None)),
            )
        });

        let identity = LocalIdentity::generate("Sender").unwrap();
        let send = std::thread::spawn(move || send_files(addr, &identity, "123456", &[src]));
        // Prompt arrives before any file bytes are accepted.
        let prompt = match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
            ReceiverEvent::Incoming(p) => p,
            ReceiverEvent::Finished(m) => panic!("finished early: {m}"),
            ReceiverEvent::PinRotated { .. } => panic!("unexpected pin rotation"),
        };
        assert_eq!(prompt.sender_name, "Sender");
        assert!(prompt.pin_ok);
        assert_eq!(prompt.sender_fingerprint.len(), 19);
        assert_eq!(prompt.files, vec![("hello.txt".to_string(), 12)]);
        assert_eq!(prompt.trust, TrustAssessment::Unknown);
        prompt.answer(Some(dest.clone()));
        send.join().unwrap().unwrap();
        match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
            ReceiverEvent::Finished(m) => assert!(m.contains("received 1 file"), "{m}"),
            ReceiverEvent::Incoming(_) => panic!("unexpected second prompt"),
            ReceiverEvent::PinRotated { .. } => panic!("unexpected pin rotation"),
        }
        assert_eq!(
            fs::read(dest.join("hello.txt")).unwrap(),
            b"hello nearby".to_vec()
        );
        stop.store(true, Ordering::Relaxed);
        // Wake the accept loop so the thread can observe the stop flag.
        let _ = TcpStream::connect(addr);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief2141_devices_duplicate_ptr_preserved_bare_srv_once() {
        use crabby_core::nearby::DnsRecord;
        let rec = |name: &str, data: RecordData| DnsRecord {
            name: name.to_string(),
            rtype: 0,
            class: 1,
            ttl: 120,
            data,
        };
        let srv = |port: u16, target: &str| RecordData::Srv {
            priority: 0,
            weight: 0,
            port,
            target: target.to_string(),
        };
        // Duplicate PTR instances each become a device (as
        // before); the bare SRV instance is appended once and
        // the PTR-listed one is not re-appended.
        let packet = DnsPacket {
            answers: vec![
                rec("_crabby._tcp.local", RecordData::Ptr("alpha._crabby._tcp.local".into())),
                rec("_crabby._tcp.local", RecordData::Ptr("alpha._crabby._tcp.local".into())),
                rec("alpha._crabby._tcp.local", srv(5001, "alpha.local")),
                rec("beta._crabby._tcp.local", srv(5002, "beta.local")),
                rec("alpha.local", RecordData::A(Ipv4Addr::new(192, 168, 1, 10))),
                rec("beta.local", RecordData::A(Ipv4Addr::new(192, 168, 1, 11))),
            ],
            ..Default::default()
        };
        let from: SocketAddr = "10.0.0.9:5353".parse().unwrap();
        let devices = devices_from_packet(&packet, from);
        assert_eq!(devices.len(), 3, "{devices:?}");
        assert_eq!(devices[0].name, "alpha");
        assert_eq!(devices[1].name, "alpha");
        assert_eq!(devices[0].addr.to_string(), "192.168.1.10:5001");
        assert_eq!(devices[2].name, "beta");
        assert_eq!(devices[2].addr.to_string(), "192.168.1.11:5002");
        assert!(devices_from_packet(&DnsPacket::default(), from).is_empty());
    }

    #[test]
    fn trusted_auto_accept_skips_prompt() {
        let dir =
            std::env::temp_dir().join(format!("crabby-app-nearby-auto-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("auto.txt");
        fs::write(&src, b"auto accepted").unwrap();
        let dest = dir.join("inbox");

        let sender_id = LocalIdentity::generate("Sender").unwrap();
        let mut store = TrustStore::in_memory();
        store.trust(&sender_id.device, Some(true)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = channel::<ReceiverEvent>();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let handle = std::thread::spawn(move || {
            receiver_loop(
                listener,
                receiver_id,
                Arc::new(Mutex::new(PinGuard::new("123456".to_string()))),
                thread_stop,
                tx,
                Arc::new(Mutex::new(store)),
                Arc::new(Mutex::new(None)),
                Arc::new(Mutex::new(Some(dest.clone()))),
            )
        });
        send_files(addr, &sender_id, "123456", &[src]).unwrap();
        // No Incoming prompt: straight to Finished with the auto note.
        match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
            ReceiverEvent::Finished(m) => {
                assert!(m.contains("auto-accepted"), "{m}");
            }
            ReceiverEvent::Incoming(_) => panic!("auto-accept should skip the prompt"),
            ReceiverEvent::PinRotated { .. } => panic!("unexpected pin rotation"),
        }
        assert_eq!(
            fs::read(dir.join("inbox/auto.txt")).unwrap(),
            b"auto accepted".to_vec()
        );
        stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(addr);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
