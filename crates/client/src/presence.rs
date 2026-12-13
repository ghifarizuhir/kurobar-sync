//! Encrypted, ephemeral presence and remote-command payloads.
//!
//! The relay stores these blobs but cannot read them: payloads are encrypted
//! with the space key and signed by the sending device. Every blob is bound to
//! its context (device, kind, timestamp, command id) through the AEAD
//! associated data, so a relay cannot move a status or command to another
//! device or replay it under a different id.

use kurobar_protocol::crypto::{
    b64_encode, b64_to_32, b64_to_64, decrypt_payload, encrypt_payload_with_nonce, random_bytes,
    sign_ed25519, verify_ed25519, NONCE_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::config::SyncConfig;

pub const STATUS_PROTOCOL_VERSION: u32 = 1;
pub const STATUS_KIND_NOTCH: &str = "notch";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MediaStatus {
    pub has_media: bool,
    pub playing: bool,
    pub title: String,
    pub artist: String,
    pub source_app: String,
    pub position_secs: u64,
    pub duration_secs: u64,
    pub shuffle: bool,
    pub repeat: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct VolumeStatus {
    pub percent: u8,
    pub muted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NotchPresence {
    pub media: MediaStatus,
    pub volume: VolumeStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RemoteAction {
    PlayPause,
    Next,
    Prev,
    Shuffle,
    Repeat,
    ToggleMute,
    SetVolume { percent: u8 },
    Seek { position_secs: u64 },
}

impl RemoteAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PlayPause => "play_pause",
            Self::Next => "next",
            Self::Prev => "prev",
            Self::Shuffle => "shuffle",
            Self::Repeat => "repeat",
            Self::ToggleMute => "toggle_mute",
            Self::SetVolume { .. } => "set_volume",
            Self::Seek { .. } => "seek",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteCommand {
    pub v: u32,
    pub created_at: i64,
    pub action: RemoteAction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusPayload {
    pub v: u32,
    pub updated_at: i64,
    pub presence: NotchPresence,
}

/// The encrypted part of a status or command as stored by the relay.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedBlob {
    pub nonce: String,
    pub ciphertext: String,
    pub sig: String,
}

pub fn status_aad(device_id: &str, kind: &str, updated_at: i64) -> String {
    format!("kurobar-status-v1:{device_id}:{kind}:{updated_at}")
}

pub fn command_aad(
    from_device: &str,
    target_device: &str,
    command_id: &str,
    created_at: i64,
) -> String {
    format!("kurobar-command-v1:{from_device}:{target_device}:{command_id}:{created_at}")
}

fn signature_message(aad: &str, nonce: &str, ciphertext: &str) -> Vec<u8> {
    format!("{aad}\n{nonce}\n{ciphertext}").into_bytes()
}

fn seal(
    space_key: &[u8; 32],
    secret: &[u8; 32],
    aad: &str,
    plaintext: &[u8],
) -> Result<SealedBlob, String> {
    let nonce: [u8; NONCE_BYTES] = random_bytes();
    let nonce_b64 = b64_encode(&nonce);
    let ciphertext = encrypt_payload_with_nonce(space_key, aad.as_bytes(), plaintext, &nonce)?;
    let sig = b64_encode(&sign_ed25519(
        secret,
        &signature_message(aad, &nonce_b64, &ciphertext),
    )?);
    Ok(SealedBlob {
        nonce: nonce_b64,
        ciphertext,
        sig,
    })
}

fn open(
    space_key: &[u8; 32],
    sender_public: &[u8; 32],
    aad: &str,
    blob: &SealedBlob,
) -> Result<Vec<u8>, String> {
    let signature = b64_to_64(&blob.sig, "blob signature")?;
    verify_ed25519(
        sender_public,
        &signature_message(aad, &blob.nonce, &blob.ciphertext),
        &signature,
    )?;
    decrypt_payload(space_key, aad.as_bytes(), &blob.nonce, &blob.ciphertext)
}

pub fn seal_status(
    space_key: &[u8; 32],
    secret: &[u8; 32],
    device_id: &str,
    kind: &str,
    payload: &StatusPayload,
) -> Result<SealedBlob, String> {
    let aad = status_aad(device_id, kind, payload.updated_at);
    let plaintext = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    seal(space_key, secret, &aad, &plaintext)
}

pub fn open_status(
    space_key: &[u8; 32],
    sender_public: &[u8; 32],
    device_id: &str,
    kind: &str,
    updated_at: i64,
    blob: &SealedBlob,
) -> Result<StatusPayload, String> {
    let aad = status_aad(device_id, kind, updated_at);
    let plaintext = open(space_key, sender_public, &aad, blob)?;
    let payload: StatusPayload =
        serde_json::from_slice(&plaintext).map_err(|e| format!("status payload: {e}"))?;
    if payload.v != STATUS_PROTOCOL_VERSION {
        return Err(format!("unsupported status version {}", payload.v));
    }
    if payload.updated_at != updated_at {
        return Err("status timestamp does not match envelope".into());
    }
    Ok(payload)
}

pub fn seal_command(
    space_key: &[u8; 32],
    secret: &[u8; 32],
    from_device: &str,
    target_device: &str,
    command_id: &str,
    command: &RemoteCommand,
) -> Result<SealedBlob, String> {
    let aad = command_aad(from_device, target_device, command_id, command.created_at);
    let plaintext = serde_json::to_vec(command).map_err(|e| e.to_string())?;
    seal(space_key, secret, &aad, &plaintext)
}

pub fn open_command(
    space_key: &[u8; 32],
    sender_public: &[u8; 32],
    from_device: &str,
    target_device: &str,
    command_id: &str,
    created_at: i64,
    blob: &SealedBlob,
) -> Result<RemoteCommand, String> {
    let aad = command_aad(from_device, target_device, command_id, created_at);
    let plaintext = open(space_key, sender_public, &aad, blob)?;
    let command: RemoteCommand =
        serde_json::from_slice(&plaintext).map_err(|e| format!("command payload: {e}"))?;
    if command.v != STATUS_PROTOCOL_VERSION {
        return Err(format!("unsupported command version {}", command.v));
    }
    if command.created_at != created_at {
        return Err("command timestamp does not match envelope".into());
    }
    Ok(command)
}

pub fn sender_public(value: &str) -> Result<[u8; 32], String> {
    b64_to_32(value, "sender ed25519 key")
}

fn config_keys(config: &SyncConfig) -> Vec<[u8; 32]> {
    let mut keys: Vec<(u32, [u8; 32])> = config
        .space_keys
        .iter()
        .filter_map(|entry| {
            b64_to_32(&entry.key, "space_key")
                .ok()
                .map(|key| (entry.epoch, key))
        })
        .collect();
    if keys.is_empty() {
        if let Ok(key) = config.space_key() {
            keys.push((config.epoch, key));
        }
    }
    keys.sort_by_key(|(epoch, _)| std::cmp::Reverse(*epoch));
    keys.into_iter().map(|(_, key)| key).collect()
}

/// Try every known epoch key. Status blobs do not carry an epoch; after a
/// rotation the new key is tried first and old blobs still decrypt.
pub fn open_status_with_config(
    config: &SyncConfig,
    sender_public: &[u8; 32],
    device_id: &str,
    kind: &str,
    updated_at: i64,
    blob: &SealedBlob,
) -> Result<StatusPayload, String> {
    let mut last = "no space keys".to_string();
    for key in config_keys(config) {
        match open_status(&key, sender_public, device_id, kind, updated_at, blob) {
            Ok(payload) => return Ok(payload),
            Err(error) => last = error,
        }
    }
    Err(last)
}

pub fn open_command_with_config(
    config: &SyncConfig,
    sender_public: &[u8; 32],
    from_device: &str,
    target_device: &str,
    command_id: &str,
    created_at: i64,
    blob: &SealedBlob,
) -> Result<RemoteCommand, String> {
    let mut last = "no space keys".to_string();
    for key in config_keys(config) {
        match open_command(
            &key,
            sender_public,
            from_device,
            target_device,
            command_id,
            created_at,
            blob,
        ) {
            Ok(command) => return Ok(command),
            Err(error) => last = error,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kurobar_protocol::crypto::generate_device_keypair;

    fn presence() -> StatusPayload {
        StatusPayload {
            v: STATUS_PROTOCOL_VERSION,
            updated_at: 1_767_000_000,
            presence: NotchPresence {
                media: MediaStatus {
                    has_media: true,
                    playing: true,
                    title: "Night Drive".into(),
                    artist: "Kuro".into(),
                    source_app: "spotify".into(),
                    position_secs: 42,
                    duration_secs: 210,
                    shuffle: false,
                    repeat: true,
                },
                volume: VolumeStatus {
                    percent: 64,
                    muted: false,
                },
            },
        }
    }

    #[test]
    fn status_round_trip() {
        let keys = generate_device_keypair();
        let space_key = [7u8; 32];
        let payload = presence();
        let blob =
            seal_status(&space_key, &keys.ed25519_secret, "dev_a", "notch", &payload).unwrap();
        let opened = open_status(
            &space_key,
            &keys.ed25519_public,
            "dev_a",
            "notch",
            payload.updated_at,
            &blob,
        )
        .unwrap();
        assert_eq!(opened, payload);
    }

    #[test]
    fn status_is_bound_to_device_and_time() {
        let keys = generate_device_keypair();
        let space_key = [7u8; 32];
        let payload = presence();
        let blob =
            seal_status(&space_key, &keys.ed25519_secret, "dev_a", "notch", &payload).unwrap();
        assert!(open_status(
            &space_key,
            &keys.ed25519_public,
            "dev_b",
            "notch",
            payload.updated_at,
            &blob
        )
        .is_err());
        assert!(open_status(
            &space_key,
            &keys.ed25519_public,
            "dev_a",
            "notch",
            payload.updated_at + 1,
            &blob
        )
        .is_err());
    }

    #[test]
    fn tampered_status_is_rejected() {
        let keys = generate_device_keypair();
        let space_key = [7u8; 32];
        let payload = presence();
        let mut blob =
            seal_status(&space_key, &keys.ed25519_secret, "dev_a", "notch", &payload).unwrap();
        let mut bytes = kurobar_protocol::crypto::b64_decode(&blob.ciphertext).unwrap();
        bytes[0] ^= 0x01;
        blob.ciphertext = b64_encode(&bytes);
        assert!(open_status(
            &space_key,
            &keys.ed25519_public,
            "dev_a",
            "notch",
            payload.updated_at,
            &blob
        )
        .is_err());
    }

    #[test]
    fn command_round_trip() {
        let keys = generate_device_keypair();
        let space_key = [9u8; 32];
        let command = RemoteCommand {
            v: STATUS_PROTOCOL_VERSION,
            created_at: 1_767_000_100,
            action: RemoteAction::SetVolume { percent: 35 },
        };
        let blob = seal_command(
            &space_key,
            &keys.ed25519_secret,
            "phone",
            "desktop",
            "cmd_1",
            &command,
        )
        .unwrap();
        let opened = open_command(
            &space_key,
            &keys.ed25519_public,
            "phone",
            "desktop",
            "cmd_1",
            command.created_at,
            &blob,
        )
        .unwrap();
        assert_eq!(opened, command);
        assert!(open_command(
            &space_key,
            &keys.ed25519_public,
            "phone",
            "other",
            "cmd_1",
            command.created_at,
            &blob
        )
        .is_err());
    }
}
