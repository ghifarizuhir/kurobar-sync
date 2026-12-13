//! Sync config, status, and wire view types shared by desktop and mobile.
//!
//! Config files hold device secrets. The app installs a [`ConfigProtector`]
//! backed by the OS keyring (desktop) or Android Keystore (mobile); the file is
//! then sealed with that protector and written with 0600 permissions on Unix.
//! Without a protector the file stays plaintext for harnesses and tests.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use kurobar_protocol::crypto::{b64_encode, b64_to_32, random_bytes};

/// File prefix for a sealed config. Plaintext configs start with `{`.
pub const CONFIG_MAGIC: &[u8] = b"KUROBAR-SYNC-1\n";

/// Encrypts and decrypts the config file at rest.
///
/// The protector may use a key that never leaves the platform secure store
/// (Android Keystore) or an OS keyring; the shared client only sees opaque
/// bytes.
pub trait ConfigProtector: Send + Sync {
    fn label(&self) -> &'static str;
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, String>;
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, String>;
}

static PROTECTOR: OnceLock<Box<dyn ConfigProtector>> = OnceLock::new();

/// Installs the process-wide protector. Returns false when one already exists.
pub fn install_protector(protector: Box<dyn ConfigProtector>) -> bool {
    PROTECTOR.set(protector).is_ok()
}

/// Label of the installed protector (`os-keyring`, `android-keystore`, ...).
pub fn protection_label() -> Option<&'static str> {
    PROTECTOR.get().map(|protector| protector.label())
}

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
        Self::load_with(
            config_dir,
            PROTECTOR.get().map(|protector| protector.as_ref()),
        )
    }

    /// Load using an explicit protector. Tests and harnesses pass `None` to
    /// read and write plaintext files.
    pub fn load_with(
        config_dir: &Path,
        protector: Option<&dyn ConfigProtector>,
    ) -> Result<Option<Self>, String> {
        let path = Self::path(config_dir);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("read sync config: {error}")),
        };
        let sealed = bytes.starts_with(CONFIG_MAGIC);
        let raw = if sealed {
            let protector = protector.ok_or_else(|| {
                "sync config is encrypted, but secure storage is not available".to_string()
            })?;
            protector
                .open(&bytes[CONFIG_MAGIC.len()..])
                .map_err(|error| format!("decrypt sync config: {error}"))?
        } else {
            bytes
        };
        let raw = String::from_utf8(raw).map_err(|error| format!("parse sync config: {error}"))?;
        let mut config: Self =
            serde_json::from_str(&raw).map_err(|error| format!("parse sync config: {error}"))?;
        config.normalize_keys();
        // Migrate a legacy plaintext config as soon as secure storage exists.
        if !sealed && protector.is_some() {
            config.save_with(config_dir, protector)?;
        }
        Ok(Some(config))
    }

    pub fn save(&self, config_dir: &Path) -> Result<(), String> {
        self.save_with(
            config_dir,
            PROTECTOR.get().map(|protector| protector.as_ref()),
        )
    }

    /// Save using an explicit protector. `None` writes a plaintext 0600 file.
    pub fn save_with(
        &self,
        config_dir: &Path,
        protector: Option<&dyn ConfigProtector>,
    ) -> Result<(), String> {
        fs::create_dir_all(config_dir).map_err(|e| e.to_string())?;
        let path = Self::path(config_dir);
        let raw = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let bytes = match protector {
            Some(protector) => {
                let mut sealed = CONFIG_MAGIC.to_vec();
                sealed.extend(
                    protector
                        .seal(&raw)
                        .map_err(|error| format!("encrypt sync config: {error}"))?,
                );
                sealed
            }
            None => raw,
        };
        let tmp = config_dir.join("sync.json.tmp");
        fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        #[cfg(windows)]
        {
            if path.exists() {
                fs::remove_file(&path).map_err(|e| e.to_string())?;
            }
        }
        fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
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
    /// Where the sync config secrets live (`os-keyring`, `android-keystore`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<String>,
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

    struct XorProtector;

    impl ConfigProtector for XorProtector {
        fn label(&self) -> &'static str {
            "test-xor"
        }

        fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
            Ok(plaintext.iter().map(|byte| byte ^ 0x5a).collect())
        }

        fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, String> {
            Ok(sealed.iter().map(|byte| byte ^ 0x5a).collect())
        }
    }

    #[test]
    fn sealed_config_round_trip_and_migration() {
        let dir =
            std::env::temp_dir().join(format!("kurobar-config-sealed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let protector = XorProtector;
        let config = config();

        config.save_with(&dir, Some(&protector)).unwrap();
        let bytes = fs::read(SyncConfig::path(&dir)).unwrap();
        assert!(bytes.starts_with(CONFIG_MAGIC));
        assert!(!bytes.windows(8).any(|window| window == b"spc_demo"));
        let loaded = SyncConfig::load_with(&dir, Some(&protector))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.space_id, config.space_id);
        assert_eq!(loaded.ed25519_secret, config.ed25519_secret);

        // A plaintext config left by an older build is migrated on load.
        config.save_with(&dir, None).unwrap();
        let bytes = fs::read(SyncConfig::path(&dir)).unwrap();
        assert!(bytes.starts_with(b"{"));
        let loaded = SyncConfig::load_with(&dir, Some(&protector))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.device_id, config.device_id);
        let bytes = fs::read(SyncConfig::path(&dir)).unwrap();
        assert!(bytes.starts_with(CONFIG_MAGIC));

        // Without a protector the sealed file is refused, never guessed at.
        assert!(SyncConfig::load_with(&dir, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
