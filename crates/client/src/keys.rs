//! Epoch key delivery and rotation.
//!
//! The space key is versioned. Pairing starts at epoch 1; a rotating device
//! generates a new key, wraps it for every other active device with X25519,
//! uploads the wrapped keys, and keeps the old epochs for decrypting history.

use kurobar_protocol::crypto::{
    b64_encode, b64_to_32, random_bytes, unwrap_epoch_key, wrap_epoch_key, x25519_shared,
};

use super::client::RelayClient;
use super::config::SyncConfig;

/// Fetch wrapped keys for this device and merge any new epochs into `config`.
/// Returns true when a key was added; callers should persist the config.
pub async fn sync_epoch_keys(
    config: &mut SyncConfig,
    client: &RelayClient,
) -> Result<bool, String> {
    let records = client.keys(&config.space_id).await?;
    if records.is_empty() {
        return Ok(false);
    }
    let mut devices = None;
    let mut changed = false;
    for record in records {
        if record.epoch <= 0 {
            continue;
        }
        let epoch = record.epoch as u32;
        if config.has_key(epoch) {
            continue;
        }
        let Some(from_device_id) = record.from_device_id.clone() else {
            continue;
        };
        if devices.is_none() {
            devices = Some(client.devices(&config.space_id).await?);
        }
        let sender = devices
            .as_ref()
            .and_then(|devices| {
                devices
                    .iter()
                    .find(|device| device.id == from_device_id && device.revoked_at.is_none())
            })
            .ok_or_else(|| format!("key sender {from_device_id} is not an active device"))?;
        let sender_public = b64_to_32(&sender.x25519_pub, "sender x25519 key")?;
        let shared = x25519_shared(&config.x25519_secret()?, &sender_public);
        let key = unwrap_epoch_key(
            &shared,
            &config.space_id,
            epoch,
            &config.device_id,
            &record.wrapped_key,
        )?;
        config.add_space_key(epoch, b64_encode(&key));
        changed = true;
    }
    Ok(changed)
}

/// Generate the next space key and deliver it to every other active device.
/// Returns the new epoch; the caller persists `config`.
pub async fn rotate_space_key(
    config: &mut SyncConfig,
    client: &RelayClient,
) -> Result<u32, String> {
    let devices = client.devices(&config.space_id).await?;
    let targets: Vec<_> = devices
        .into_iter()
        .filter(|device| device.id != config.device_id && device.revoked_at.is_none())
        .collect();
    let epoch = config.current_epoch() + 1;
    let key: [u8; 32] = random_bytes();
    let secret = config.x25519_secret()?;
    let mut wrapped = Vec::with_capacity(targets.len());
    for target in targets {
        let target_public = b64_to_32(&target.x25519_pub, "target x25519 key")?;
        let shared = x25519_shared(&secret, &target_public);
        let blob = wrap_epoch_key(&shared, &config.space_id, epoch, &target.id, &key)?;
        wrapped.push((target.id, blob));
    }
    // Upload even with no targets so the relay records the new space epoch.
    client
        .upload_keys(&config.space_id, epoch, &wrapped)
        .await?;
    config.add_space_key(epoch, b64_encode(&key));
    Ok(epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EpochKey;

    fn config() -> SyncConfig {
        let key = b64_encode(&[1u8; 32]);
        SyncConfig {
            relay_url: "http://127.0.0.1:8787".into(),
            space_id: "spc_1".into(),
            device_id: "dev_a".into(),
            device_name: "test".into(),
            platform: "linux".into(),
            ed25519_secret: b64_encode(&[2u8; 32]),
            ed25519_public: b64_encode(&[3u8; 32]),
            x25519_secret: b64_encode(&[4u8; 32]),
            x25519_public: b64_encode(&[5u8; 32]),
            space_key: key.clone(),
            epoch: 1,
            space_keys: vec![EpochKey { epoch: 1, key }],
        }
    }

    #[test]
    fn adding_a_key_moves_the_current_epoch() {
        let mut config = config();
        config.add_space_key(3, b64_encode(&[9u8; 32]));
        assert_eq!(config.current_epoch(), 3);
        assert_eq!(config.space_key().unwrap(), [9u8; 32]);
        assert_eq!(config.key_for_epoch(1).unwrap(), [1u8; 32]);
        assert_eq!(config.space_keys.len(), 2);
    }
}
