//! Renderer sandbox v1: policy + capability detection.
//! Honest state: browser is single-process today. This module is
//! the contract for the renderer-process split: deny-by-default
//! capabilities, per-origin process keying, and OS mechanism
//! selection (Linux seccomp+Landlock+namespaces, macOS Seatbelt,
//! Windows AppContainer+restricted token). No unsafe, no C deps:
//! enforcement lands with the process split; policy decisions and
//! capability reporting are real and tested now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsMechanism {
    SeccompLandlock,
    Seatbelt,
    AppContainer,
    Unsupported,
}
pub fn mechanism() -> OsMechanism {
    if cfg!(target_os = "linux") {
        OsMechanism::SeccompLandlock
    } else if cfg!(target_os = "macos") {
        OsMechanism::Seatbelt
    } else if cfg!(windows) {
        OsMechanism::AppContainer
    } else {
        OsMechanism::Unsupported
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RendererPolicy {
    pub origin: String,
    pub network: bool,
    pub filesystem: bool,
    pub gpu: bool,
    pub max_memory_mib: u32,
    pub max_cpu_ms_per_frame: u32,
}
impl RendererPolicy {
    pub fn for_origin(origin: &str) -> Self {
        Self {
            origin: origin.to_string(),
            network: false,
            filesystem: false,
            gpu: false,
            max_memory_mib: 512,
            max_cpu_ms_per_frame: 50,
        }
    }
    pub fn allows(&self, cap: &str) -> bool {
        match cap {
            "network" => self.network,
            "filesystem" => self.filesystem,
            "gpu" => self.gpu,
            _ => false,
        }
    }
}
/// Site-isolation key: scheme + registrable domain (curated PSL).
/// chief1111: parse properly -- the old split-on-':' keyed
/// every IPv6 origin to "https://[", polluted the key with
/// userinfo, and preserved scheme case. Opaque origins
/// (file/data/about/blob/view-source/unparseable) key per-URL
/// by hash so unrelated opaque documents never share a process,
/// even when the parser yields a host (`file://server/...`).
pub fn isolation_key(url: &str) -> String {
    match crate::url::parse_absolute(url) {
        Some(parsed)
            if !parsed.host.is_empty()
                && !matches!(
                    parsed.scheme.as_str(),
                    "file" | "data" | "about" | "blob" | "view-source"
                ) =>
        {
            let site = crate::public_suffix::registrable_domain(&parsed.host)
                .unwrap_or_else(|| parsed.host.clone());
            let site = if site.contains(':') {
                format!("[{site}]")
            } else {
                site
            };
            format!("{}://{}", parsed.scheme, site)
        }
        _ => {
            let digest = foundation::crypto::sha256(url.as_bytes());
            let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
            format!("opaque://{hex}")
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1111_isolation_key_ipv6_userinfo_opaque() {
        assert_ne!(
            isolation_key("https://[2001:db8::1]/"),
            isolation_key("https://[::1]/")
        );
        assert_eq!(
            isolation_key("HTTPS://user:pass@www.example.com/a"),
            "https://example.com"
        );
        assert_ne!(
            isolation_key("file:///a.html"),
            isolation_key("file:///b.html")
        );
        assert_ne!(
            isolation_key("data:text/html,a"),
            isolation_key("data:text/html,b")
        );
    }
    #[test]
    fn opaque_schemes_key_per_url_even_with_host() {
        // Host-form opaque URLs must not share a process key just
        // because the parser yields a non-empty host.
        assert_ne!(
            isolation_key("file://localhost/a.html"),
            isolation_key("file://localhost/b.html")
        );
        assert_ne!(
            isolation_key("file://server/share/a.html"),
            isolation_key("file://server/share/b.html")
        );
        assert_ne!(
            isolation_key("blob:https://example.com/11111111-1111-1111-1111-111111111111"),
            isolation_key("blob:https://example.com/22222222-2222-2222-2222-222222222222")
        );
        assert_ne!(
            isolation_key("view-source:https://example.com/a"),
            isolation_key("view-source:https://example.com/b")
        );
        assert_ne!(isolation_key("about:blank"), isolation_key("about:srcdoc"));
        // Tuple origins still key by site.
        assert_eq!(
            isolation_key("https://www.example.com/a"),
            isolation_key("https://api.example.com/b")
        );
    }
    #[test]
    fn deny_by_default() {
        let p = RendererPolicy::for_origin("https://example.com");
        assert!(!p.allows("network") && !p.allows("filesystem") && !p.allows("anything"));
    }
    #[test]
    fn isolation_keys() {
        assert_eq!(
            isolation_key("https://www.example.co.uk/a"),
            "https://example.co.uk"
        );
        assert_ne!(
            isolation_key("https://a.github.io/"),
            isolation_key("https://b.github.io/")
        );
    }
}
