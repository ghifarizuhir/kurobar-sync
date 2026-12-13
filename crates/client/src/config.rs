//! Sync config, status, and wire view types shared by desktop and mobile.
//!
//! Config files hold device secrets; callers pass the app data directory and
//! the file is written with 0600 permissions on Unix. Android app data is
//! already sandboxed per app.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use kurobar_protocol::crypto::{b64_encode, b64_to_32, random_bytes};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochKey {
    pub epoch: u32,
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    pub relay_url: String,
    pub space_id: String,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub ed25519_secret: String,
    pub ed25519_public: String,
    pub x25519_secret: String,
    pub x25519_public: String,
    pub space_key: String,
    pub epoch: u32,
    /// Newest key is current; older epochs stay for decrypting history.
    #[serde(default)]
    pub space_keys: Vec<EpochKey>,
}

impl SyncConfig {
    pub fn path(config_dir: &Path) -> PathBuf {
        config_dir.join("sync.json")
    }

    pub fn load(config_dir: &Path) -> Result<Option<Self>, String> {
        let path = Self::path(config_dir);
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("read sync config: {error}")),
        };
        serde_json::from_str(&raw)
            .map(|mut config: Self| {
                config.normalize_keys();
                Some(config)
            })
            .map_err(|error| format!("parse sync config: {error}"))
    }

    pub fn save(&self, config_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(config_dir).map_err(|e| e.to_string())?;
        let path = Self::path(config_dir);
        let raw = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        fs::write(&path, raw).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn delete(config_dir: &Path) -> Result<(), String> {
        match fs::remove_file(Self::path(config_dir)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!("remove sync config: {error}")),
        }
    }

    pub fn ed25519_secret(&self) -> Result<[u8; 32], String> {
        b64_to_32(&self.ed25519_secret, "ed25519_secret")
    }

    pub fn x25519_secret(&self) -> Result<[u8; 32], String> {
        b64_to_32(&self.x25519_secret, "x25519_secret")
    }

    /// Current (highest) epoch key. Falls back to the legacy `space_key`.
    pub fn space_key(&self) -> Result<[u8; 32], String> {
        if let Some(entry) = self.space_keys.iter().max_by_key(|entry| entry.epoch) {
            return b64_to_32(&entry.key, "space_key");
        }
        b64_to_32(&self.space_key, "space_key")
    }

    pub fn current_epoch(&self) -> u32 {
        self.space_keys
            .iter()
            .map(|entry| entry.epoch)
            .max()
            .unwrap_or(self.epoch)
    }

    pub fn key_for_epoch(&self, epoch: u32) -> Option<[u8; 32]> {
        if let Some(entry) = self.space_keys.iter().find(|entry| entry.epoch == epoch) {
            return b64_to_32(&entry.key, "space_key").ok();
        }
        if epoch == self.epoch {
            return b64_to_32(&self.space_key, "space_key").ok();
        }
        None
    }

    pub fn has_key(&self, epoch: u32) -> bool {
        self.key_for_epoch(epoch).is_some()
    }

    pub fn add_space_key(&mut self, epoch: u32, key: String) {
        if let Some(existing) = self
            .space_keys
            .iter_mut()
            .find(|entry| entry.epoch == epoch)
        {
            existing.key = key;
        } else {
            self.space_keys.push(EpochKey { epoch, key });
        }
        self.normalize_keys();
    }

    /// Keep `space_key`/`epoch` pointing at the newest entry so older builds
    /// and logs still see the active key.
    pub fn normalize_keys(&mut self) {
        if self.space_keys.is_empty() && !self.space_key.is_empty() {
            self.space_keys.push(EpochKey {
                epoch: self.epoch.max(1),
                key: self.space_key.clone(),
            });
        }
        if !self.space_key.is_empty()
            && !self
                .space_keys
                .iter()
                .any(|entry| entry.epoch == self.epoch)
        {
            self.space_keys.push(EpochKey {
                epoch: self.epoch.max(1),
                key: self.space_key.clone(),
            });
        }
        if let Some(current) = self
            .space_keys
            .iter()
            .max_by_key(|entry| entry.epoch)
            .cloned()
        {
            self.epoch = current.epoch;
            self.space_key = current.key;
        }
        self.space_keys.sort_by_key(|entry| entry.epoch);
        self.space_keys.dedup_by_key(|entry| entry.epoch);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SyncStatus {
    pub paired: bool,
    pub connected: bool,
    pub relay_url: Option<String>,
    pub space_id: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub cursor: i64,
    pub pending_outbox: i64,
    pub last_sync_at: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingStart {
    pub pairing_id: String,
    pub token: String,
    pub uri: String,
    pub qr_svg: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDeviceView {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingStatus {
    pub status: String,
    pub expires_at: String,
    pub pending_device: Option<PendingDeviceView>,
    pub sas: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinStart {
    pub space_id: String,
    pub sas: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
    pub created_at: String,
    pub last_seen_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncReport {
    pub pushed: usize,
    pub pulled: usize,
    pub applied: usize,
    #[serde(default)]
    pub keys_updated: bool,
    pub updated: Vec<String>,
}

pub fn device_name() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "desktop".to_string())
}

pub fn platform() -> String {
    std::env::consts::OS.to_string()
}

pub fn new_device_keys() -> kurobar_protocol::crypto::DeviceKeypair {
    kurobar_protocol::crypto::generate_device_keypair()
}

pub fn new_space_key() -> [u8; 32] {
    random_bytes()
}

pub fn encode(bytes: &[u8]) -> String {
    b64_encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SyncConfig {
        SyncConfig {
            relay_url: "http://127.0.0.1:8787".into(),
            space_id: "spc_demo".into(),
            device_id: "dev_demo".into(),
            device_name: "test".into(),
            platform: "linux".into(),
            ed25519_secret: encode(&[1u8; 32]),
            ed25519_public: encode(&[2u8; 32]),
            x25519_secret: encode(&[3u8; 32]),
            x25519_public: encode(&[4u8; 32]),
            space_key: encode(&[5u8; 32]),
            epoch: 1,
            space_keys: vec![],
        }
    }

    #[test]
    fn config_round_trip() {
        let dir = std::env::temp_dir().join(format!("kurobar-config-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let config = config();
        config.save(&dir).unwrap();
        let loaded = SyncConfig::load(&dir).unwrap().unwrap();
        assert_eq!(loaded.space_id, config.space_id);
        assert_eq!(loaded.space_key, config.space_key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(SyncConfig::path(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        SyncConfig::delete(&dir).unwrap();
        assert!(SyncConfig::load(&dir).unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
