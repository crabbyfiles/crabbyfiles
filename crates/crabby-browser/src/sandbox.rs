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
pub fn isolation_key(url: &str) -> String {
    let scheme = url.split("://").next().unwrap_or("about");
    let host = url
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split(['/', ':', '?', '#'])
        .next()
        .unwrap_or("");
    format!(
        "{scheme}://{}",
        crate::public_suffix::registrable_domain(host).unwrap_or_else(|| host.to_string())
    )
}
#[cfg(test)]
mod tests {
    use super::*;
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
