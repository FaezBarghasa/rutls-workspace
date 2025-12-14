use crate::client::config::{ClientConfig, ClientHelloSpec};

pub struct ConfigBuilder {
    config: ClientConfig,
}

impl ConfigBuilder {
    pub fn new() -> Self {
        Self {
            config: ClientConfig {
                fingerprint: None,
                // ... other fields initialized to default
            },
        }
    }

    pub fn with_fingerprint(mut self, spec: ClientHelloSpec) -> Self {
        self.config.fingerprint = Some(spec);
        self
    }

    pub fn build(self) -> ClientConfig {
        self.config
    }
}
