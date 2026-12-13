//! Pull/push loop shared by desktop and Android.
//!
//! Local mutations are appended to the SQLite outbox by `kurobar-store`.
//! `sync_once` encrypts pending rows, uploads them, pulls remote envelopes,
//! verifies signatures, decrypts, and applies last-writer-wins per entity.

use kurobar_protocol::{
    crypto::{
        b64_encode, b64_to_32, decrypt_payload, encrypt_payload_with_nonce, random_bytes,
        sign_envelope, verify_envelope, NONCE_BYTES,
    },
    EntityType, OpEnvelope, OpKind, PROTOCOL_VERSION,
};
use kurobar_store::{
    apply_remote_note_db, apply_remote_preference_db, apply_remote_reminder_db, get_state,
    list_pending_outbox_db, mark_outbox_acked_db, mark_outbox_sent_db, now_unix, set_state,
    OutboxRow, RemoteNotePayload, RemotePreferencePayload, RemoteReminderPayload,
};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use super::client::RelayClient;
use super::config::{SyncConfig, SyncReport};
use super::keys::sync_epoch_keys;

pub const CURSOR_KEY: &str = "sync_cursor";

pub struct SyncEngine {
    config: SyncConfig,
    db: Arc<Mutex<Connection>>,
    client: RelayClient,
}

impl SyncEngine {
    pub fn new(config: SyncConfig, db: Arc<Mutex<Connection>>) -> Result<Self, String> {
        let client = RelayClient::new(&config)?;
        Ok(Self { config, db, client })
    }

    pub fn pending_outbox(&self) -> Result<i64, String> {
        let conn = self.db.lock().map_err(|e| e.to_string())?;
        Ok(list_pending_outbox_db(&conn)?.len() as i64)
    }

    pub fn cursor(&self) -> Result<i64, String> {
        let conn = self.db.lock().map_err(|e| e.to_string())?;
        Ok(get_state(&conn, CURSOR_KEY)?
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(0))
    }

    pub fn config(&self) -> &SyncConfig {
        &self.config
    }

    /// Fetch and merge any rotated epoch keys. Returns true if the config
    /// changed and should be persisted.
    pub async fn refresh_keys(&mut self) -> Result<bool, String> {
        sync_epoch_keys(&mut self.config, &self.client).await
    }

    pub async fn flush_outbox(&self) -> Result<usize, String> {
        let pending: Vec<OutboxRow> = {
            let conn = self.db.lock().map_err(|e| e.to_string())?;
            list_pending_outbox_db(&conn)?
        };
        if pending.is_empty() {
            return Ok(0);
        }

        let space_key = self.config.space_key()?;
        let secret = self.config.ed25519_secret()?;
        let epoch = self.config.current_epoch();
        let mut envelopes = Vec::with_capacity(pending.len());
        for row in &pending {
            let entity: EntityType = row
                .entity_type
                .parse()
                .map_err(|e| format!("outbox entity: {e}"))?;
            let kind: OpKind = row.kind.parse().map_err(|e| format!("outbox kind: {e}"))?;
            let mut envelope = OpEnvelope {
                v: PROTOCOL_VERSION,
                op_id: row.op_id.clone(),
                space_id: self.config.space_id.clone(),
                device_id: self.config.device_id.clone(),
                epoch,
                entity,
                entity_id: row.entity_id.clone(),
                kind,
                hlc: row.hlc.clone(),
                created_at: row.created_at,
                nonce: String::new(),
                ciphertext: String::new(),
                sig: String::new(),
            };
            let nonce: [u8; NONCE_BYTES] = random_bytes();
            envelope.nonce = b64_encode(&nonce);
            let header = envelope.header_bytes()?;
            envelope.ciphertext = encrypt_payload_with_nonce(
                &space_key,
                &header,
                row.payload_json.as_bytes(),
                &nonce,
            )?;
            sign_envelope(&secret, &mut envelope)?;
            envelopes.push(envelope);
        }

        let response = self
            .client
            .post_ops(&self.config.space_id, &envelopes)
            .await?;
        let mut seqs: HashMap<String, i64> = HashMap::new();
        for accepted in response.accepted.into_iter().chain(response.duplicates) {
            seqs.insert(accepted.op_id, accepted.seq);
        }

        {
            let conn = self.db.lock().map_err(|e| e.to_string())?;
            let now = now_unix();
            for row in &pending {
                mark_outbox_sent_db(&conn, &row.op_id, now)?;
                if let Some(seq) = seqs.get(&row.op_id) {
                    mark_outbox_acked_db(&conn, &row.op_id, *seq)?;
                }
            }
        }
        Ok(pending.len())
    }

    pub async fn pull_ops(&mut self) -> Result<SyncReport, String> {
        let mut devices = self.device_keys().await?;
        let mut cursor = self.cursor()?;
        let mut pulled = 0usize;
        let mut applied = 0usize;
        let mut keys_updated = false;
        let mut updated = HashSet::new();

        loop {
            let response = self
                .client
                .get_ops(&self.config.space_id, cursor, 200)
                .await?;
            if response.ops.is_empty() {
                break;
            }
            for item in &response.ops {
                let envelope = &item.envelope;
                let public = match devices.get(&envelope.device_id) {
                    Some(public) => *public,
                    None => {
                        devices = self.device_keys().await?;
                        *devices
                            .get(&envelope.device_id)
                            .ok_or_else(|| format!("unknown device {}", envelope.device_id))?
                    }
                };
                verify_envelope(&public, envelope)?;
                let header = envelope.header_bytes()?;
                let space_key = match self.config.key_for_epoch(envelope.epoch) {
                    Some(key) => key,
                    None => {
                        keys_updated |= self.refresh_keys().await?;
                        self.config
                            .key_for_epoch(envelope.epoch)
                            .ok_or_else(|| format!("no space key for epoch {}", envelope.epoch))?
                    }
                };
                let plaintext =
                    decrypt_payload(&space_key, &header, &envelope.nonce, &envelope.ciphertext)?;

                let changed = {
                    let mut conn = self.db.lock().map_err(|e| e.to_string())?;
                    let changed = match envelope.entity {
                        EntityType::Note => {
                            let payload: RemoteNotePayload = serde_json::from_slice(&plaintext)
                                .map_err(|e| format!("remote note payload: {e}"))?;
                            apply_remote_note_db(
                                &mut conn,
                                &envelope.entity_id,
                                &payload,
                                &envelope.hlc,
                                &envelope.device_id,
                            )?
                        }
                        EntityType::Reminder => {
                            let payload: RemoteReminderPayload = serde_json::from_slice(&plaintext)
                                .map_err(|e| format!("remote reminder payload: {e}"))?;
                            apply_remote_reminder_db(
                                &mut conn,
                                &envelope.entity_id,
                                &payload,
                                &envelope.hlc,
                                &envelope.device_id,
                            )?
                        }
                        EntityType::Preference => {
                            let payload: RemotePreferencePayload =
                                serde_json::from_slice(&plaintext)
                                    .map_err(|e| format!("remote preference payload: {e}"))?;
                            apply_remote_preference_db(
                                &mut conn,
                                &payload,
                                &envelope.hlc,
                                &envelope.device_id,
                                now_unix(),
                            )?
                        }
                    };
                    cursor = item.seq;
                    set_state(&conn, CURSOR_KEY, &cursor.to_string())?;
                    changed
                };
                pulled += 1;
                if changed {
                    applied += 1;
                    updated.insert(envelope.entity.as_str().to_string());
                }
            }
            if !response.has_more {
                break;
            }
        }

        Ok(SyncReport {
            pushed: 0,
            pulled,
            applied,
            keys_updated,
            updated: updated.into_iter().collect(),
        })
    }

    pub async fn sync_once(&mut self) -> Result<SyncReport, String> {
        let keys_updated = self.refresh_keys().await?;
        let pushed = self.flush_outbox().await?;
        let mut report = self.pull_ops().await?;
        report.pushed = pushed;
        report.keys_updated |= keys_updated;
        Ok(report)
    }

    async fn device_keys(&self) -> Result<HashMap<String, [u8; 32]>, String> {
        let devices = self.client.devices(&self.config.space_id).await?;
        let mut map = HashMap::new();
        for device in devices {
            map.insert(
                device.id,
                b64_to_32(&device.ed25519_pub, "device ed25519 key")?,
            );
        }
        Ok(map)
    }
}
