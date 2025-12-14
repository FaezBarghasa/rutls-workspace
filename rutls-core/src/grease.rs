//! GREASE (Generate Random Extensions And Sustain Extensibility) support.
//!
//! GREASE values are used to prevent protocol ossification by inserting
//! random-looking but valid values into TLS ClientHello messages.
//!
//! See RFC 8701 for the specification.

use rand::Rng;

/// Valid GREASE values as defined in RFC 8701
pub const GREASE_VALUES: &[u16] = &[
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// GREASE value holder
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GreaseValue(u16);

impl GreaseValue {
    /// Create a specific GREASE value
    pub fn new(value: u16) -> Option<Self> {
        if is_grease(value) {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Generate a random GREASE value
    pub fn random() -> Self {
        let mut rng = rand::thread_rng();
        let idx = rng.gen_range(0..GREASE_VALUES.len());
        Self(GREASE_VALUES[idx])
    }

    /// Generate multiple unique random GREASE values
    pub fn random_unique(count: usize) -> Vec<Self> {
        let mut rng = rand::thread_rng();
        let mut values: Vec<u16> = GREASE_VALUES.to_vec();

        // Fisher-Yates shuffle
        for i in (1..values.len()).rev() {
            let j = rng.gen_range(0..=i);
            values.swap(i, j);
        }

        values.into_iter().take(count).map(|v| Self(v)).collect()
    }

    /// Get the raw u16 value
    pub fn value(&self) -> u16 {
        self.0
    }
}

impl From<GreaseValue> for u16 {
    fn from(g: GreaseValue) -> u16 {
        g.0
    }
}

/// Check if a value is a valid GREASE value
pub fn is_grease(value: u16) -> bool {
    (value & 0x0f0f) == 0x0a0a
}

/// GREASE generator for consistent values within a ClientHello
#[derive(Debug)]
pub struct GreaseGenerator {
    /// Values to use for extensions
    extension_values: Vec<GreaseValue>,
    /// Values to use for cipher suites
    cipher_values: Vec<GreaseValue>,
    /// Values to use for named groups
    group_values: Vec<GreaseValue>,
    /// Current index for each category
    extension_idx: usize,
    cipher_idx: usize,
    group_idx: usize,
}

impl GreaseGenerator {
    /// Create a new generator with random values
    pub fn new() -> Self {
        Self {
            extension_values: GreaseValue::random_unique(4),
            cipher_values: GreaseValue::random_unique(2),
            group_values: GreaseValue::random_unique(2),
            extension_idx: 0,
            cipher_idx: 0,
            group_idx: 0,
        }
    }

    /// Create a generator with Chrome-like behavior
    pub fn chrome() -> Self {
        // Chrome typically uses the same GREASE value for all extensions
        // but different ones for ciphers and groups
        let ext = GreaseValue::random();
        Self {
            extension_values: vec![ext],
            cipher_values: GreaseValue::random_unique(2),
            group_values: GreaseValue::random_unique(1),
            extension_idx: 0,
            cipher_idx: 0,
            group_idx: 0,
        }
    }

    /// Create a generator with fixed values for testing
    pub fn fixed(extension: u16, cipher: u16, group: u16) -> Option<Self> {
        Some(Self {
            extension_values: vec![GreaseValue::new(extension)?],
            cipher_values: vec![GreaseValue::new(cipher)?],
            group_values: vec![GreaseValue::new(group)?],
            extension_idx: 0,
            cipher_idx: 0,
            group_idx: 0,
        })
    }

    /// Create a generator with Firefox-like behavior
    pub fn firefox() -> Self {
        // Firefox uses less aggressive GREASE
        Self {
            extension_values: GreaseValue::random_unique(2),
            cipher_values: GreaseValue::random_unique(1),
            group_values: GreaseValue::random_unique(1),
            extension_idx: 0,
            cipher_idx: 0,
            group_idx: 0,
        }
    }

    /// Create a generator with fully random values
    pub fn random() -> Self {
        Self::new()
    }

    /// Create a generator that doesn't use GREASE
    pub fn none() -> Self {
        // Use a fixed non-GREASE value that will be filtered out
        Self {
            extension_values: vec![],
            cipher_values: vec![],
            group_values: vec![],
            extension_idx: 0,
            cipher_idx: 0,
            group_idx: 0,
        }
    }

    /// Create a generator with specific fixed values
    pub fn fixed_values(values: Vec<u16>) -> Self {
        let grease_values: Vec<GreaseValue> =
            values.iter().filter_map(|&v| GreaseValue::new(v)).collect();

        Self {
            extension_values: grease_values.clone(),
            cipher_values: grease_values.clone(),
            group_values: grease_values,
            extension_idx: 0,
            cipher_idx: 0,
            group_idx: 0,
        }
    }

    /// Get the next GREASE value for an extension
    pub fn next_extension(&mut self) -> u16 {
        if self.extension_values.is_empty() {
            return 0x0a0a; // Default GREASE value
        }
        let value = self.extension_values[self.extension_idx % self.extension_values.len()];
        self.extension_idx += 1;
        value.value()
    }

    /// Get the next GREASE value for a cipher suite
    pub fn next_cipher(&mut self) -> u16 {
        if self.cipher_values.is_empty() {
            return 0x0a0a;
        }
        let value = self.cipher_values[self.cipher_idx % self.cipher_values.len()];
        self.cipher_idx += 1;
        value.value()
    }

    /// Get the next GREASE value for a named group
    pub fn next_group(&mut self) -> u16 {
        if self.group_values.is_empty() {
            return 0x0a0a;
        }
        let value = self.group_values[self.group_idx % self.group_values.len()];
        self.group_idx += 1;
        value.value()
    }

    /// Reset all indices
    pub fn reset(&mut self) {
        self.extension_idx = 0;
        self.cipher_idx = 0;
        self.group_idx = 0;
    }
}

impl Default for GreaseGenerator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_grease() {
        assert!(is_grease(0x0a0a));
        assert!(is_grease(0x1a1a));
        assert!(is_grease(0xfafa));
        assert!(!is_grease(0x1234));
        assert!(!is_grease(0x0000));
    }

    #[test]
    fn test_grease_value_random() {
        let g = GreaseValue::random();
        assert!(is_grease(g.value()));
    }

    #[test]
    fn test_grease_generator() {
        let mut gen = GreaseGenerator::new();
        let ext1 = gen.next_extension();
        let ext2 = gen.next_extension();

        assert!(is_grease(ext1));
        assert!(is_grease(ext2));
    }

    #[test]
    fn test_grease_generator_chrome() {
        let mut gen = GreaseGenerator::chrome();
        // Chrome uses same extension GREASE value
        let ext1 = gen.next_extension();
        let ext2 = gen.next_extension();
        assert_eq!(ext1, ext2);
    }
}
