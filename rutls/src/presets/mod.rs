//! Browser fingerprint presets.
//!
//! This module provides ready-to-use ClientHelloSpec configurations that mimic
//! the TLS fingerprints of popular browsers.

mod chrome;
mod firefox;
mod ios;

pub use chrome::*;
pub use firefox::*;
pub use ios::*;

use rutls_core::spec::ClientHelloSpec;

/// Get a preset by name
pub fn get_preset(name: &str) -> Option<ClientHelloSpec> {
    match name.to_lowercase().as_str() {
        "chrome_120" | "chrome120" => Some(chrome_120()),
        "chrome_118" | "chrome118" => Some(chrome_118()),
        "chrome_110" | "chrome110" => Some(chrome_110()),
        "firefox_120" | "firefox120" => Some(firefox_120()),
        "firefox_115" | "firefox115" => Some(firefox_115()),
        "safari_ios_17" | "ios17" => Some(safari_ios_17()),
        "safari_ios_16" | "ios16" => Some(safari_ios_16()),
        _ => None,
    }
}

/// List all available preset names
pub fn list_presets() -> &'static [&'static str] {
    &[
        "chrome_120",
        "chrome_118",
        "chrome_110",
        "firefox_120",
        "firefox_115",
        "safari_ios_17",
        "safari_ios_16",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_preset() {
        assert!(get_preset("chrome_120").is_some());
        assert!(get_preset("unknown").is_none());
    }

    #[test]
    fn test_list_presets() {
        let presets = list_presets();
        assert!(!presets.is_empty());
        assert!(presets.contains(&"chrome_120"));
    }
}
