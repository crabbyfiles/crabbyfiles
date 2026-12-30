//! Shared OS keychain backend for Calendar (Leap-21): the
//! same backend Crabby Mail uses, so the standalone Calendar
//! binary reads (and rotation-writes) the refresh token Mail
//! filed at sign-in instead of needing it pasted via env.
//!
//! The calendar crate deliberately does not depend on the
//! mail crate (standalone apps stay standalone, same
//! precedent as the duplicated MD5 in `dav_auth` and the
//! vault in `oauth_vault`), so the backend is duplicated
//! here with **identical addressing**: service
//! `crabby-mail`, account `<email>:oauth-refresh:<provider>`,
//! and on Linux the exact same Secret Service attributes
//! (`application=crabby-mail`) — changing any of those would
//! make Mail's entry invisible to Calendar, which is the
//! whole point of sharing. Keep the two copies in step.
//!
//! Backends, all pure Rust with no new dependencies:
//! - Linux: freedesktop Secret Service over the session
//!   D-Bus (`platform::dbus_client`), plain
//!   (unencrypted-session) algorithm.
//! - Windows: Credential Manager generic credentials.
//! - macOS: Keychain generic passwords.
//! - Anything else: an honest `Unsupported` error. There is
//!   deliberately **no file fallback**.
//!
//! Values never appear in `Debug`, errors, or logs.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

/// Service name Mail files shared secrets under; Calendar
/// uses the identical name so one sign-in serves both.
pub const KEYCHAIN_SERVICE: &str = "crabby-mail";

/// Keychain account key for a remembered account password.
pub fn password_key(email: &str) -> String {
    format!("{}:password", email.trim().to_ascii_lowercase())
}

/// Keychain account key for an OAuth refresh token.
pub fn oauth_refresh_key(email: &str, provider_id: &str) -> String {
    format!(
        "{}:oauth-refresh:{}",
        email.trim().to_ascii_lowercase(),
        provider_id
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeychainError {
    /// No backend on this OS; keep the credential session-only.
    Unsupported(String),
    /// Backend exists but could not be reached (no session bus,
    /// no Secret Service provider, FFI failure).
    Unavailable(String),
    /// The keyring/collection is locked and unlocking needs an
    /// interactive prompt this client does not drive yet.
    Locked(String),
    /// Caller passed an empty service/account/value.
    Invalid(String),
}

impl fmt::Display for KeychainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeychainError::Unsupported(m) => write!(f, "no OS keychain backend: {m}"),
            KeychainError::Unavailable(m) => write!(f, "OS keychain unavailable: {m}"),
            KeychainError::Locked(m) => write!(f, "OS keychain is locked: {m}"),
            KeychainError::Invalid(m) => write!(f, "keychain request invalid: {m}"),
        }
    }
}

impl std::error::Error for KeychainError {}

pub type KeychainResult<T> = Result<T, KeychainError>;

fn validate(service: &str, account: &str) -> KeychainResult<()> {
    if service.trim().is_empty() || account.trim().is_empty() {
        return Err(KeychainError::Invalid(
            "service and account must be non-empty".into(),
        ));
    }
    if service.chars().any(|c| c.is_control()) || account.chars().any(|c| c.is_control()) {
        return Err(KeychainError::Invalid(
            "service and account must not contain control characters".into(),
        ));
    }
    Ok(())
}

/// A secret store. Implementations must not log or persist the
/// value anywhere except the OS keychain itself.
pub trait SecretStore {
    /// `Ok(None)` when no entry exists (not an error).
    fn get(&self, service: &str, account: &str) -> KeychainResult<Option<String>>;
    /// Create or replace an entry.
    fn set(&self, service: &str, account: &str, value: &str) -> KeychainResult<()>;
    /// `Ok(true)` when an entry was removed.
    fn delete(&self, service: &str, account: &str) -> KeychainResult<bool>;
    /// Human label for the UI, e.g. "OS keychain (Secret Service)".
    fn backend_label(&self) -> &'static str;
}

/// In-memory store for tests and for explicitly session-only
/// runs. Never touches disk.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<HashMap<(String, String), String>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.entries.lock().map(|e| e.len()).unwrap_or(0)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for MemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MemorySecretStore {{ entries: {} }}", self.len())
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, service: &str, account: &str) -> KeychainResult<Option<String>> {
        validate(service, account)?;
        Ok(self
            .entries
            .lock()
            .map_err(|_| KeychainError::Unavailable("memory store poisoned".into()))?
            .get(&(service.to_string(), account.to_string()))
            .cloned())
    }
    fn set(&self, service: &str, account: &str, value: &str) -> KeychainResult<()> {
        validate(service, account)?;
        if value.is_empty() {
            return Err(KeychainError::Invalid(
                "refusing to store an empty secret".into(),
            ));
        }
        self.entries
            .lock()
            .map_err(|_| KeychainError::Unavailable("memory store poisoned".into()))?
            .insert(
                (service.to_string(), account.to_string()),
                value.to_string(),
            );
        Ok(())
    }
    fn delete(&self, service: &str, account: &str) -> KeychainResult<bool> {
        validate(service, account)?;
        Ok(self
            .entries
            .lock()
            .map_err(|_| KeychainError::Unavailable("memory store poisoned".into()))?
            .remove(&(service.to_string(), account.to_string()))
            .is_some())
    }
    fn backend_label(&self) -> &'static str {
        "memory only (not saved)"
    }
}

/// The OS keychain for this platform.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemSecretStore;

impl SystemSecretStore {
    pub fn new() -> Self {
        Self
    }
}

impl SecretStore for SystemSecretStore {
    fn get(&self, service: &str, account: &str) -> KeychainResult<Option<String>> {
        validate(service, account)?;
        platform_get(service, account)
    }
    fn set(&self, service: &str, account: &str, value: &str) -> KeychainResult<()> {
        validate(service, account)?;
        if value.is_empty() {
            return Err(KeychainError::Invalid(
                "refusing to store an empty secret".into(),
            ));
        }
        platform_set(service, account, value)
    }
    fn delete(&self, service: &str, account: &str) -> KeychainResult<bool> {
        validate(service, account)?;
        platform_delete(service, account)
    }
    fn backend_label(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            "OS keychain (Secret Service)"
        }
        #[cfg(windows)]
        {
            "OS keychain (Windows Credential Manager)"
        }
        #[cfg(target_os = "macos")]
        {
            "OS keychain (macOS Keychain)"
        }
        #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
        {
            "no OS keychain on this platform"
        }
    }
}

// ---------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
mod secret_service {
    use super::{KeychainError, KeychainResult};
    use platform::dbus::Value;
    use platform::dbus_client::{session_bus_addresses, Connection};
    use std::time::Duration;

    const DEST: &str = "org.freedesktop.secrets";
    const SERVICE_PATH: &str = "/org/freedesktop/secrets";
    const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
    const COLLECTION_PATH: &str = "/org/freedesktop/secrets/aliases/default";
    const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
    const ITEM_IFACE: &str = "org.freedesktop.Secret.Item";
    const NO_PROMPT: &str = "/";

    fn unavailable(e: impl std::fmt::Display) -> KeychainError {
        KeychainError::Unavailable(format!("Secret Service: {e}"))
    }

    /// Attributes identifying one Crabby Mail entry. Search and
    /// create use the exact same set so replace finds its item.
    pub fn attributes(service: &str, account: &str) -> Value {
        Value::dict(
            "s",
            "s",
            vec![
                (
                    Value::String("application".into()),
                    Value::String("crabby-mail".into()),
                ),
                (
                    Value::String("service".into()),
                    Value::String(service.to_string()),
                ),
                (
                    Value::String("account".into()),
                    Value::String(account.to_string()),
                ),
            ],
        )
    }

    /// `CreateItem` properties: `a{sv}` with Label + Attributes.
    pub fn item_properties(service: &str, account: &str) -> KeychainResult<Value> {
        let label = format!("Crabby Mail ({account})");
        Ok(Value::dict(
            "s",
            "v",
            vec![
                (
                    Value::String("org.freedesktop.Secret.Item.Label".into()),
                    Value::variant(Value::String(label)).map_err(unavailable)?,
                ),
                (
                    Value::String("org.freedesktop.Secret.Item.Attributes".into()),
                    Value::variant(attributes(service, account)).map_err(unavailable)?,
                ),
            ],
        ))
    }

    /// The secret struct `(oayays)`: session, parameters (empty
    /// for the plain algorithm), value bytes, content type.
    pub fn secret_struct(session_path: &str, value: &str) -> Value {
        Value::Struct(vec![
            Value::ObjectPath(session_path.to_string()),
            Value::array("y", Vec::new()),
            Value::array("y", value.bytes().map(Value::Byte).collect::<Vec<_>>()),
            Value::String("text/plain; charset=utf8".into()),
        ])
    }

    fn object_paths(value: Option<&Value>) -> Vec<String> {
        match value {
            Some(Value::Array { items, .. }) => items
                .iter()
                .filter_map(|item| match item {
                    Value::ObjectPath(p) => Some(p.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Parse a `SearchItems` reply: `(ao unlocked, ao locked)`.
    pub fn parse_search_items(reply: &[Value]) -> (Vec<String>, Vec<String>) {
        (object_paths(reply.first()), object_paths(reply.get(1)))
    }

    /// Parse a `GetSecrets` reply: `a{o(oayays)}`. Returns the
    /// first secret's UTF-8 value.
    pub fn parse_get_secrets(reply: &[Value]) -> KeychainResult<Option<String>> {
        let Some(Value::Array { items, .. }) = reply.first() else {
            return Ok(None);
        };
        for item in items {
            let Value::DictEntry(_, secret) = item else {
                continue;
            };
            let Value::Struct(fields) = &**secret else {
                continue;
            };
            if let Some(Value::Array { items: bytes, .. }) = fields.get(2) {
                let raw: Vec<u8> = bytes
                    .iter()
                    .filter_map(|b| match b {
                        Value::Byte(v) => Some(*v),
                        _ => None,
                    })
                    .collect();
                return Ok(Some(String::from_utf8_lossy(&raw).into_owned()));
            }
        }
        Ok(None)
    }

    struct Session {
        conn: Connection,
        path: String,
    }

    fn open_session() -> KeychainResult<Session> {
        let addresses = session_bus_addresses().map_err(unavailable)?;
        let mut conn = Connection::connect_any(&addresses).map_err(unavailable)?;
        let reply = conn
            .call_timeout(
                Some(DEST),
                SERVICE_PATH,
                Some(SERVICE_IFACE),
                "OpenSession",
                &[
                    Value::String("plain".into()),
                    Value::variant(Value::String(String::new())).map_err(unavailable)?,
                ],
                Duration::from_secs(10),
            )
            .map_err(unavailable)?;
        let path = match reply.get(1) {
            Some(Value::ObjectPath(p)) => p.clone(),
            _ => return Err(unavailable("OpenSession returned no session path")),
        };
        Ok(Session { conn, path })
    }

    impl Session {
        fn call(
            &mut self,
            path: &str,
            iface: &str,
            member: &str,
            args: &[Value],
        ) -> KeychainResult<Vec<Value>> {
            self.conn
                .call_timeout(
                    Some(DEST),
                    path,
                    Some(iface),
                    member,
                    args,
                    Duration::from_secs(15),
                )
                .map_err(unavailable)
        }

        /// Item paths for (service, account), unlocking when the
        /// service allows it without a prompt.
        fn find_items(&mut self, service: &str, account: &str) -> KeychainResult<Vec<String>> {
            let reply = self.call(
                SERVICE_PATH,
                SERVICE_IFACE,
                "SearchItems",
                &[attributes(service, account)],
            )?;
            let (mut unlocked, locked) = parse_search_items(&reply);
            if !locked.is_empty() {
                let reply = self.call(
                    SERVICE_PATH,
                    SERVICE_IFACE,
                    "Unlock",
                    &[Value::array(
                        "o",
                        locked
                            .iter()
                            .map(|p| Value::ObjectPath(p.clone()))
                            .collect(),
                    )],
                )?;
                let prompt = match reply.get(1) {
                    Some(Value::ObjectPath(p)) => p.clone(),
                    _ => NO_PROMPT.to_string(),
                };
                if prompt != NO_PROMPT {
                    return Err(KeychainError::Locked(
                        "the login keyring needs an unlock prompt; unlock it and retry".into(),
                    ));
                }
                unlocked.extend(object_paths(reply.first()));
            }
            Ok(unlocked)
        }
    }

    pub fn get(service: &str, account: &str) -> KeychainResult<Option<String>> {
        let mut session = open_session()?;
        let items = session.find_items(service, account)?;
        if items.is_empty() {
            return Ok(None);
        }
        let reply = session.call(
            SERVICE_PATH,
            SERVICE_IFACE,
            "GetSecrets",
            &[
                Value::array(
                    "o",
                    items.iter().map(|p| Value::ObjectPath(p.clone())).collect(),
                ),
                Value::ObjectPath(session.path.clone()),
            ],
        )?;
        parse_get_secrets(&reply)
    }

    pub fn set(service: &str, account: &str, value: &str) -> KeychainResult<()> {
        let mut session = open_session()?;
        let reply = session.call(
            COLLECTION_PATH,
            COLLECTION_IFACE,
            "CreateItem",
            &[
                item_properties(service, account)?,
                secret_struct(&session.path.clone(), value),
                Value::Bool(true), // replace an existing entry
            ],
        )?;
        match reply.get(1) {
            Some(Value::ObjectPath(prompt)) if prompt != NO_PROMPT => Err(KeychainError::Locked(
                "the login keyring needs an unlock prompt; unlock it and retry".into(),
            )),
            _ => Ok(()),
        }
    }

    pub fn delete(service: &str, account: &str) -> KeychainResult<bool> {
        let mut session = open_session()?;
        let items = session.find_items(service, account)?;
        let mut removed = false;
        for item in &items {
            let reply = session.call(item, ITEM_IFACE, "Delete", &[])?;
            match reply.first() {
                Some(Value::ObjectPath(prompt)) if prompt != NO_PROMPT => {
                    return Err(KeychainError::Locked(
                        "the login keyring needs an unlock prompt; unlock it and retry".into(),
                    ));
                }
                _ => removed = true,
            }
        }
        Ok(removed)
    }
}

#[cfg(target_os = "linux")]
fn platform_get(service: &str, account: &str) -> KeychainResult<Option<String>> {
    secret_service::get(service, account)
}
#[cfg(target_os = "linux")]
fn platform_set(service: &str, account: &str, value: &str) -> KeychainResult<()> {
    secret_service::set(service, account, value)
}
#[cfg(target_os = "linux")]
fn platform_delete(service: &str, account: &str) -> KeychainResult<bool> {
    secret_service::delete(service, account)
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
mod windows_cred {
    use super::{KeychainError, KeychainResult};
    use std::ffi::c_void;

    // Credential Manager generic credentials (wincred.h). The
    // target name is "<service>/<account>"; the secret is stored
    // as UTF-16 bytes in CredentialBlob.
    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    const ERROR_NOT_FOUND: u32 = 1168;

    #[repr(C)]
    struct CredentialW {
        flags: u32,
        cred_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written_low: u32,
        last_written_high: u32,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        fn CredFree(buffer: *mut c_void);
        fn GetLastError() -> u32;
    }

    fn wide(s: &str) -> Vec<u16> {
        foundation::text::wide(s)
    }

    fn target(service: &str, account: &str) -> Vec<u16> {
        wide(&format!("{service}/{account}"))
    }

    fn last_error(what: &str) -> KeychainError {
        let code = unsafe { GetLastError() };
        KeychainError::Unavailable(format!("{what} failed (Windows error {code})"))
    }

    pub fn get(service: &str, account: &str) -> KeychainResult<Option<String>> {
        let target = target(service, account);
        let mut cred: *mut CredentialW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NOT_FOUND {
                return Ok(None);
            }
            return Err(last_error("CredReadW"));
        }
        let value = unsafe {
            let blob = std::slice::from_raw_parts(
                (*cred).credential_blob,
                (*cred).credential_blob_size as usize,
            );
            let units: Vec<u16> = blob
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        };
        unsafe { CredFree(cred as *mut c_void) };
        Ok(Some(value))
    }

    pub fn set(service: &str, account: &str, value: &str) -> KeychainResult<()> {
        let mut target = target(service, account);
        let mut user = wide(account);
        let mut blob: Vec<u8> = value
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        let cred = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target.as_mut_ptr(),
            comment: std::ptr::null_mut(),
            last_written_low: 0,
            last_written_high: 0,
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            target_alias: std::ptr::null_mut(),
            user_name: user.as_mut_ptr(),
        };
        if unsafe { CredWriteW(&cred, 0) } == 0 {
            return Err(last_error("CredWriteW"));
        }
        Ok(())
    }

    pub fn delete(service: &str, account: &str) -> KeychainResult<bool> {
        let target = target(service, account);
        if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NOT_FOUND {
                return Ok(false);
            }
            return Err(last_error("CredDeleteW"));
        }
        Ok(true)
    }
}

#[cfg(windows)]
fn platform_get(service: &str, account: &str) -> KeychainResult<Option<String>> {
    windows_cred::get(service, account)
}
#[cfg(windows)]
fn platform_set(service: &str, account: &str, value: &str) -> KeychainResult<()> {
    windows_cred::set(service, account, value)
}
#[cfg(windows)]
fn platform_delete(service: &str, account: &str) -> KeychainResult<bool> {
    windows_cred::delete(service, account)
}

// ---------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
mod macos_keychain {
    use super::{KeychainError, KeychainResult};
    use std::ffi::{c_char, c_void, CString};

    // Security.framework generic-password keychain items. The
    // SecKeychain* API is deprecated in favour of SecItem*, but
    // remains functional and needs no CoreFoundation dictionary
    // plumbing; service/account are the item's identity.
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_AUTH_FAILED: i32 = -25293;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecKeychainAddGenericPassword(
            keychain: *mut c_void,
            service_name_length: u32,
            service_name: *const c_char,
            account_name_length: u32,
            account_name: *const c_char,
            password_length: u32,
            password_data: *const c_void,
            item_ref: *mut *mut c_void,
        ) -> i32;
        fn SecKeychainFindGenericPassword(
            keychain_or_array: *mut c_void,
            service_name_length: u32,
            service_name: *const c_char,
            account_name_length: u32,
            account_name: *const c_char,
            password_length: *mut u32,
            password_data: *mut *mut c_void,
            item_ref: *mut *mut c_void,
        ) -> i32;
        fn SecKeychainItemModifyAttributesAndData(
            item_ref: *mut c_void,
            attr_list: *const c_void,
            length: u32,
            data: *const c_void,
        ) -> i32;
        fn SecKeychainItemDelete(item_ref: *mut c_void) -> i32;
        fn SecKeychainItemFreeContent(attr_list: *mut c_void, data: *mut c_void) -> i32;
        fn CFRelease(cf: *const c_void);
    }

    fn cstring(s: &str) -> KeychainResult<CString> {
        CString::new(s)
            .map_err(|_| KeychainError::Invalid("service/account must not contain NUL".into()))
    }

    fn status_error(what: &str, status: i32) -> KeychainError {
        if status == ERR_SEC_AUTH_FAILED {
            KeychainError::Locked(format!("{what}: keychain authentication failed"))
        } else {
            KeychainError::Unavailable(format!("{what} failed (OSStatus {status})"))
        }
    }

    /// Find an item, returning (item_ref, Option<value>). The
    /// caller owns the item ref and must CFRelease it.
    fn find(
        service: &str,
        account: &str,
        want_value: bool,
    ) -> KeychainResult<Option<(*mut c_void, Option<String>)>> {
        let service_c = cstring(service)?;
        let account_c = cstring(account)?;
        let mut length: u32 = 0;
        let mut data: *mut c_void = std::ptr::null_mut();
        let mut item: *mut c_void = std::ptr::null_mut();
        let status = unsafe {
            SecKeychainFindGenericPassword(
                std::ptr::null_mut(),
                service.len() as u32,
                service_c.as_ptr(),
                account.len() as u32,
                account_c.as_ptr(),
                if want_value {
                    &mut length
                } else {
                    std::ptr::null_mut()
                },
                if want_value {
                    &mut data
                } else {
                    std::ptr::null_mut()
                },
                &mut item,
            )
        };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(status_error("SecKeychainFindGenericPassword", status));
        }
        let value = if want_value && !data.is_null() {
            let bytes =
                unsafe { std::slice::from_raw_parts(data as *const u8, length as usize).to_vec() };
            unsafe { SecKeychainItemFreeContent(std::ptr::null_mut(), data) };
            Some(String::from_utf8_lossy(&bytes).into_owned())
        } else {
            None
        };
        Ok(Some((item, value)))
    }

    pub fn get(service: &str, account: &str) -> KeychainResult<Option<String>> {
        match find(service, account, true)? {
            Some((item, value)) => {
                unsafe { CFRelease(item) };
                Ok(value)
            }
            None => Ok(None),
        }
    }

    pub fn set(service: &str, account: &str, value: &str) -> KeychainResult<()> {
        if let Some((item, _)) = find(service, account, false)? {
            let status = unsafe {
                SecKeychainItemModifyAttributesAndData(
                    item,
                    std::ptr::null(),
                    value.len() as u32,
                    value.as_ptr() as *const c_void,
                )
            };
            unsafe { CFRelease(item) };
            if status != 0 {
                return Err(status_error(
                    "SecKeychainItemModifyAttributesAndData",
                    status,
                ));
            }
            return Ok(());
        }
        let service_c = cstring(service)?;
        let account_c = cstring(account)?;
        let status = unsafe {
            SecKeychainAddGenericPassword(
                std::ptr::null_mut(),
                service.len() as u32,
                service_c.as_ptr(),
                account.len() as u32,
                account_c.as_ptr(),
                value.len() as u32,
                value.as_ptr() as *const c_void,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(status_error("SecKeychainAddGenericPassword", status));
        }
        Ok(())
    }

    pub fn delete(service: &str, account: &str) -> KeychainResult<bool> {
        match find(service, account, false)? {
            Some((item, _)) => {
                let status = unsafe { SecKeychainItemDelete(item) };
                unsafe { CFRelease(item) };
                if status != 0 {
                    return Err(status_error("SecKeychainItemDelete", status));
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

#[cfg(target_os = "macos")]
fn platform_get(service: &str, account: &str) -> KeychainResult<Option<String>> {
    macos_keychain::get(service, account)
}
#[cfg(target_os = "macos")]
fn platform_set(service: &str, account: &str, value: &str) -> KeychainResult<()> {
    macos_keychain::set(service, account, value)
}
#[cfg(target_os = "macos")]
fn platform_delete(service: &str, account: &str) -> KeychainResult<bool> {
    macos_keychain::delete(service, account)
}

// ---------------------------------------------------------------- other

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn platform_get(_service: &str, _account: &str) -> KeychainResult<Option<String>> {
    Err(KeychainError::Unsupported(
        "this platform has no keychain backend; credentials stay session-only".into(),
    ))
}
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn platform_set(_service: &str, _account: &str, _value: &str) -> KeychainResult<()> {
    Err(KeychainError::Unsupported(
        "this platform has no keychain backend; credentials stay session-only".into(),
    ))
}
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn platform_delete(_service: &str, _account: &str) -> KeychainResult<bool> {
    Err(KeychainError::Unsupported(
        "this platform has no keychain backend; credentials stay session-only".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_round_trip_and_validation() {
        let store = MemorySecretStore::new();
        assert_eq!(
            store
                .get(KEYCHAIN_SERVICE, "a@example.com:password")
                .unwrap(),
            None
        );
        store
            .set(KEYCHAIN_SERVICE, &password_key("A@Example.com"), "fake-pw")
            .unwrap();
        assert_eq!(
            store
                .get(KEYCHAIN_SERVICE, "a@example.com:password")
                .unwrap()
                .as_deref(),
            Some("fake-pw")
        );
        // Replace, then delete.
        store
            .set(KEYCHAIN_SERVICE, "a@example.com:password", "fake-pw-2")
            .unwrap();
        assert_eq!(store.len(), 1);
        assert!(store
            .delete(KEYCHAIN_SERVICE, "a@example.com:password")
            .unwrap());
        assert!(!store
            .delete(KEYCHAIN_SERVICE, "a@example.com:password")
            .unwrap());
        // Empty values and empty keys are refused; Debug is clean.
        assert!(store.set(KEYCHAIN_SERVICE, "x", "").is_err());
        assert!(store.get("", "x").is_err());
        store
            .set(KEYCHAIN_SERVICE, "x", "fake-secret-value")
            .unwrap();
        assert!(!format!("{store:?}").contains("fake-secret-value"));
        assert_eq!(
            oauth_refresh_key("A@Example.com", "google"),
            "a@example.com:oauth-refresh:google"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_service_value_shapes() {
        use platform::dbus::Value;
        // Attributes encode as a{ss} with the three identity keys.
        let attrs = secret_service::attributes(KEYCHAIN_SERVICE, "a@example.com:password");
        assert_eq!(attrs.signature().unwrap(), "a{ss}");
        let props =
            secret_service::item_properties(KEYCHAIN_SERVICE, "a@example.com:password").unwrap();
        assert_eq!(props.signature().unwrap(), "a{sv}");
        let secret = secret_service::secret_struct("/org/freedesktop/secrets/session/s1", "fake");
        assert_eq!(secret.signature().unwrap(), "(oayays)");
        // SearchItems reply parsing.
        let reply = vec![
            Value::array("o", vec![Value::ObjectPath("/item/1".into())]),
            Value::array("o", vec![Value::ObjectPath("/item/2".into())]),
        ];
        let (unlocked, locked) = secret_service::parse_search_items(&reply);
        assert_eq!(unlocked, vec!["/item/1"]);
        assert_eq!(locked, vec!["/item/2"]);
        // GetSecrets reply parsing.
        let reply = vec![Value::dict(
            "o",
            "(oayays)",
            vec![(
                Value::ObjectPath("/item/1".into()),
                secret_service::secret_struct("/session", "fake-token"),
            )],
        )];
        assert_eq!(
            secret_service::parse_get_secrets(&reply)
                .unwrap()
                .as_deref(),
            Some("fake-token")
        );
        assert_eq!(secret_service::parse_get_secrets(&[]).unwrap(), None);
    }
}
