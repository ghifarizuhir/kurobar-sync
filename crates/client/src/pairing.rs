//! Pairing helpers shared by desktop and mobile.
//!
//! The desktop hosts a space and shows a `kurobar://pair?...` URI. The phone
//! joins with that URI, both sides derive the same 6-digit SAS from the
//! X25519 shared secret, and the host wraps the space key after approval.

use kurobar_protocol::crypto::{
    b64_to_32, sas_code, unwrap_space_key, wrap_epoch_key, wrap_space_key, x25519_shared,
    DeviceKeypair,
};
use kurobar_store::ensure_device_id;
use rusqlite::Connection;
use std::path::Path;
use std::sync::{Arc, Mutex};

use super::client::{pending_device_public, PairingStatusRaw, RelayClient};
use super::config::{
    encode, new_device_keys, new_space_key, EpochKey, JoinStart, PairingStatus, PendingDeviceView,
    SyncConfig,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairUri {
    pub relay_url: String,
    pub space_id: Option<String>,
    pub pairing_id: String,
    pub token: String,
}

pub fn pair_uri(relay_url: &str, space_id: &str, pairing_id: &str, token: &str) -> String {
    format!(
        "kurobar://pair?relay={}&space={}&pair={}&token={}",
        relay_url.trim_end_matches('/'),
        space_id,
        pairing_id,
        token
    )
}

pub fn parse_uri(uri: &str) -> Result<PairUri, String> {
    let rest = uri
        .trim()
        .strip_prefix("kurobar://pair?")
        .ok_or_else(|| "expected kurobar://pair?... URI".to_string())?;
    let mut values = std::collections::HashMap::new();
    for part in rest.split('&') {
        if let Some((key, value)) = part.split_once('=') {
            values.insert(key, value.to_string());
        }
    }
    let relay_url = values.remove("relay").ok_or("pairing URI missing relay")?;
    let pairing_id = values.remove("pair").ok_or("pairing URI missing pair")?;
    let token = values.remove("token").ok_or("pairing URI missing token")?;
    if relay_url.trim().is_empty() || pairing_id.trim().is_empty() || token.trim().is_empty() {
        return Err("pairing URI has empty fields".into());
    }
    Ok(PairUri {
        relay_url: relay_url.trim_end_matches('/').to_string(),
        space_id: values.remove("space"),
        pairing_id,
        token,
    })
}

pub fn map_pairing_status(
    config: &SyncConfig,
    pairing_id: &str,
    status: PairingStatusRaw,
) -> PairingStatus {
    let pending_device = status.pending_device.map(|pending| PendingDeviceView {
        device_id: pending.device_id,
        device_name: pending.device_name,
        platform: pending.platform,
        ed25519_pub: pending.ed25519_pub,
        x25519_pub: pending.x25519_pub,
    });
    let sas = pending_device.as_ref().and_then(|pending| {
        let peer = pending_device_public(&pending.x25519_pub).ok()?;
        let secret = config.x25519_secret().ok()?;
        let shared = x25519_shared(&secret, &peer);
        Some(sas_code(&shared, pairing_id))
    });
    PairingStatus {
        status: status.status,
        expires_at: status.expires_at,
        pending_device,
        sas,
    }
}

/// Approve the device waiting on this pairing and wrap the space key for it.
pub async fn approve_pending(config: &SyncConfig, pairing_id: &str) -> Result<(), String> {
    let client = RelayClient::new(config)?;
    let status = client.pairing_status(pairing_id, None).await?;
    let pending = status
        .pending_device
        .ok_or_else(|| "no device is waiting for approval".to_string())?;
    let peer = b64_to_32(&pending.x25519_pub, "pending x25519 key")?;
    let shared = x25519_shared(&config.x25519_secret()?, &peer);
    let wrapped = wrap_space_key(&shared, pairing_id, &config.space_key()?)?;
    client.approve_pairing(pairing_id, &wrapped).await?;

    // Give the new device the older epoch keys as well so it can read history.
    // The current key is already delivered through the pairing response.
    let current_epoch = config.current_epoch();
    for entry in &config.space_keys {
        if entry.epoch >= current_epoch {
            continue;
        }
        let Ok(key) = b64_to_32(&entry.key, "space_key") else {
            continue;
        };
        let Ok(wrapped) = wrap_epoch_key(
            &shared,
            &config.space_id,
            entry.epoch,
            &pending.device_id,
            &key,
        ) else {
            continue;
        };
        let _ = client
            .upload_keys(
                &config.space_id,
                entry.epoch,
                &[(pending.device_id.clone(), wrapped)],
            )
            .await;
    }
    Ok(())
}

/// Create the local space on first pairing, or return the existing config.
pub async fn ensure_host_config(
    config_dir: &Path,
    db: Arc<Mutex<Connection>>,
    relay_url: &str,
    device_name: &str,
    platform: &str,
) -> Result<SyncConfig, String> {
    if let Some(config) = SyncConfig::load(config_dir)? {
        return Ok(config);
    }

    let device_id = {
        let conn = db.lock().map_err(|e| e.to_string())?;
        ensure_device_id(&conn)?
    };
    let keys = new_device_keys();
    let space_key = encode(&new_space_key());
    let mut config = SyncConfig {
        relay_url: relay_url.trim_end_matches('/').to_string(),
        space_id: String::new(),
        device_id,
        device_name: device_name.to_string(),
        platform: platform.to_string(),
        ed25519_secret: encode(&keys.ed25519_secret),
        ed25519_public: encode(&keys.ed25519_public),
        x25519_secret: encode(&keys.x25519_secret),
        x25519_public: encode(&keys.x25519_public),
        space_key: space_key.clone(),
        epoch: 1,
        space_keys: vec![EpochKey {
            epoch: 1,
            key: space_key,
        }],
    };
    let client = RelayClient::new(&config)?;
    let space_id = client
        .create_space(
            device_name,
            platform,
            &keys.ed25519_public,
            &keys.x25519_public,
        )
        .await?;
    config.space_id = space_id;
    config.save(config_dir)?;
    Ok(config)
}

/// A join that has been registered with the relay and waits for host approval.
///
/// The session lives in memory while the app polls; if the app restarts before
/// approval the key material is gone and a new pairing must be created.
pub struct JoinSession {
    pub config: SyncConfig,
    pub pairing_id: String,
    pub token: String,
    pub shared: [u8; 32],
}

#[derive(Debug)]
pub enum JoinOutcome {
    Pending,
    Approved(Box<SyncConfig>),
    Expired,
}

impl JoinSession {
    pub async fn start(
        uri: &str,
        device_id: String,
        device_name: &str,
        platform: &str,
    ) -> Result<(Self, JoinStart), String> {
        let parsed = parse_uri(uri)?;
        let keys: DeviceKeypair = new_device_keys();
        let temp = SyncConfig {
            relay_url: parsed.relay_url.clone(),
            space_id: String::new(),
            device_id,
            device_name: device_name.to_string(),
            platform: platform.to_string(),
            ed25519_secret: encode(&keys.ed25519_secret),
            ed25519_public: encode(&keys.ed25519_public),
            x25519_secret: encode(&keys.x25519_secret),
            x25519_public: encode(&keys.x25519_public),
            space_key: String::new(),
            epoch: 1,
            space_keys: Vec::new(),
        };
        let client = RelayClient::new(&temp)?;
        let joined = client
            .join_pairing(
                &parsed.pairing_id,
                &parsed.token,
                device_name,
                platform,
                &keys.ed25519_public,
                &keys.x25519_public,
            )
            .await?;
        let peer = b64_to_32(&joined.peer_x25519_pub, "peer x25519 key")?;
        let shared = x25519_shared(&keys.x25519_secret, &peer);
        let sas = sas_code(&shared, &parsed.pairing_id);
        let config = SyncConfig {
            space_id: joined.space_id.clone(),
            ..temp
        };
        let start = JoinStart {
            space_id: joined.space_id,
            sas,
            expires_at: joined.expires_at,
        };
        Ok((
            Self {
                config,
                pairing_id: parsed.pairing_id,
                token: parsed.token,
                shared,
            },
            start,
        ))
    }

    pub async fn poll(&self) -> Result<JoinOutcome, String> {
        let client = RelayClient::new(&self.config)?;
        let status = client
            .pairing_status(&self.pairing_id, Some(&self.token))
            .await?;
        match status.status.as_str() {
            "approved" => {
                let wrapped = status
                    .wrapped_key
                    .ok_or_else(|| "approved without wrapped key".to_string())?;
                let space_key =
                    encode(&unwrap_space_key(&self.shared, &self.pairing_id, &wrapped)?);
                let epoch = status.wrapped_epoch.unwrap_or(1).max(1) as u32;
                let config = SyncConfig {
                    space_key: space_key.clone(),
                    epoch,
                    space_keys: vec![EpochKey {
                        epoch,
                        key: space_key,
                    }],
                    ..self.config.clone()
                };
                Ok(JoinOutcome::Approved(Box::new(config)))
            }
            "expired" | "used" => Ok(JoinOutcome::Expired),
            _ => Ok(JoinOutcome::Pending),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pairing_uri() {
        let uri =
            "kurobar://pair?relay=http://127.0.0.1:8787&space=spc_demo&pair=pair_demo&token=tok";
        let parsed = parse_uri(uri).unwrap();
        assert_eq!(parsed.relay_url, "http://127.0.0.1:8787");
        assert_eq!(parsed.space_id.as_deref(), Some("spc_demo"));
        assert_eq!(parsed.pairing_id, "pair_demo");
        assert_eq!(parsed.token, "tok");
        assert!(parse_uri("https://example.com").is_err());
        assert!(parse_uri("kurobar://pair?pair=x&token=y").is_err());
    }

    #[test]
    fn builds_pairing_uri_that_parses_back() {
        let uri = pair_uri("http://10.0.2.2:8787/", "spc_1", "pair_1", "tok_1");
        let parsed = parse_uri(&uri).unwrap();
        assert_eq!(parsed.relay_url, "http://10.0.2.2:8787");
        assert_eq!(parsed.space_id.as_deref(), Some("spc_1"));
        assert_eq!(parsed.pairing_id, "pair_1");
        assert_eq!(parsed.token, "tok_1");
    }
}
