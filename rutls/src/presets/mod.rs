//! Browser fingerprint presets.
//!
//! This module provides ready-to-use ClientHelloSpec configurations that mimic
//! the TLS fingerprints of popular browsers.

mod android;
mod chrome;
mod edge;
mod firefox;
mod qq;
mod randomized;
mod safari;
mod three_six_zero;

pub use android::*;
pub use chrome::*;
pub use edge::*;
pub use firefox::*;
pub use qq::qq_browser;
pub use randomized::randomized;
pub use safari::*;
pub use three_six_zero::{browser_360, three_six_zero};

use rutls_core::spec::ClientHelloSpec;

/// Get a preset by name
pub fn get_preset(name: &str) -> Option<ClientHelloSpec> {
    match name.to_lowercase().as_str() {
        // Chrome
        "chrome_120" | "chrome120" => Some(chrome_120()),
        "chrome_118" | "chrome118" => Some(chrome_118()),
        "chrome_110" | "chrome110" => Some(chrome_110()),

        // Firefox
        "firefox_120" | "firefox120" => Some(firefox_120()),
        "firefox_115" | "firefox115" => Some(firefox_115()),

        // Safari/iOS
        "safari_ios_17" | "ios17" => Some(safari_ios_17()),
        "safari_ios_16" | "ios16" => Some(safari_ios_16()),
        "safari_macos_14" | "safari14" => Some(safari_macos_14()),

        // Edge
        "edge" | "edge_latest" => Some(edge()),

        // Android
        "android_11" | "android11" => Some(android_11()),
        "android_12" | "android12" => Some(android_12()),

        // Chinese browsers
        "qq" | "qq_browser" => Some(qq_browser()),
        "360" | "three_six_zero" | "browser_360" => Some(three_six_zero()),

        // Randomized
        "randomized" | "random" => Some(randomized()),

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
        "safari_macos_14",
        "edge",
        "android_11",
        "android_12",
        "qq_browser",
        "three_six_zero",
        "randomized",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_preset() {
        assert!(get_preset("chrome_120").is_some());
        assert!(get_preset("randomized").is_some());
        assert!(get_preset("android_11").is_some());
        assert!(get_preset("qq").is_some());
        assert!(get_preset("360").is_some());
        assert!(get_preset("unknown").is_none());
    }

    #[test]
    fn test_list_presets() {
        let presets = list_presets();
        assert!(!presets.is_empty());
        assert!(presets.contains(&"chrome_120"));
        assert!(presets.contains(&"randomized"));
        assert!(presets.contains(&"android_11"));
    }

    #[test]
    fn test_all_presets_valid() {
        // Ensure all listed presets can be retrieved
        for preset_name in list_presets() {
            assert!(
                get_preset(preset_name).is_some(),
                "Preset {} not found",
                preset_name
            );
        }
    }
}
