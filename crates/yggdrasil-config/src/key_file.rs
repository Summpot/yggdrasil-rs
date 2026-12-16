//! Ed25519 file compatibility shared by config input and both CLI modes.

use std::path::Path;
use zeroize::Zeroizing;

use base64::{DecodeError, Engine as _, engine::general_purpose::STANDARD};
use yggdrasil_types::{PrivateKey, sizes::PRIVATE_SEED_SIZE};

use crate::config::{ConfigError, NodeConfig};

const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const END: &str = "-----END PRIVATE KEY-----";
// PKCS#8 version 0, algorithm id-Ed25519, then a nested OCTET STRING.
const HEADER: &[u8; 16] = &[
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const DER_SIZE: usize = HEADER.len() + PRIVATE_SEED_SIZE;

impl NodeConfig {
    /// Load a PKCS#8 key using the same decoder as the PrivateKeyPath setting.
    /// Install it only after a successful read and decode.
    pub fn load_private_key(&mut self, path: &Path) -> Result<(), ConfigError> {
        let key = load(path)?;
        self.private_key = Some(hex::encode(key.as_bytes()));
        self.private_key_path = Some(path.to_owned());
        Ok(())
    }

    /// Export the configured seed in the original 64-column PKCS#8 PEM format.
    pub fn private_key_pem(&self) -> Result<String, ConfigError> {
        let key = self.get_private_key()?;
        let mut der = Zeroizing::new([0; DER_SIZE]);
        der[..HEADER.len()].copy_from_slice(HEADER);
        der[HEADER.len()..].copy_from_slice(key.seed());
        Ok(format!(
            "{BEGIN}\n{}\n{END}\n",
            STANDARD.encode(der.as_slice())
        ))
    }
}

pub(super) fn load(path: &Path) -> Result<PrivateKey, ConfigError> {
    let data =
        Zeroizing::new(std::fs::read(path).map_err(|e| ConfigError::KeyFile(e.to_string()))?);
    parse(&data)
}

fn parse(data: &[u8]) -> Result<PrivateKey, ConfigError> {
    let pem = std::str::from_utf8(data)
        .map_err(|_| ConfigError::KeyFile("Invalid UTF-8 in PEM file".into()))?;
    let begin = pem
        .find(BEGIN)
        .ok_or_else(|| ConfigError::KeyFile("No PRIVATE KEY header found".into()))?;
    let end = pem
        .find(END)
        .ok_or_else(|| ConfigError::KeyFile("No PRIVATE KEY footer found".into()))?;
    let body = pem
        .get(begin + BEGIN.len()..end)
        .ok_or_else(|| ConfigError::KeyFile("Invalid PRIVATE KEY marker order".into()))?;

    // The existing reader stops at the first '=' and ignores partial bytes.
    // Complete the last quartet with zero bits, then discard the extra bytes.
    let mut encoded = Zeroizing::new(
        body.chars()
            .take_while(|&c| c != '=')
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .into_bytes(),
    );
    let len = encoded.len() * 3 / 4;
    let padded_len = encoded.len().next_multiple_of(4);
    encoded.resize(padded_len, b'A');
    let mut der = Zeroizing::new(STANDARD.decode(encoded.as_slice()).map_err(|e| {
        let detail = match e {
            DecodeError::InvalidByte(_, b) => format!("Invalid base64 character: {}", b as char),
            _ => e.to_string(),
        };
        ConfigError::KeyFile(format!("Invalid base64: {detail}"))
    })?);
    der.truncate(len);

    // Older files may contain a longer prefix. Keep taking the final seed.
    if der.len() < DER_SIZE {
        return Err(ConfigError::KeyFile("PKCS8 data too short".into()));
    }
    Ok(PrivateKey::from_seed(
        der.last_chunk().expect("checked DER size"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_markers_and_encoding_are_errors() {
        for bytes in [format!("{END}\n{BEGIN}").as_bytes(), &[0xff][..]] {
            assert!(matches!(parse(bytes), Err(ConfigError::KeyFile(_))));
        }
    }

    #[test]
    fn export_roundtrips_random_keys_and_keeps_the_full_seed() {
        for _ in 0..8 {
            let config = NodeConfig::generate();
            let pem = config.private_key_pem().unwrap();
            assert_eq!(pem.lines().nth(1).unwrap().len(), 64);
            assert_eq!(
                parse(pem.as_bytes()).unwrap(),
                config.get_private_key().unwrap()
            );
        }
    }
}
