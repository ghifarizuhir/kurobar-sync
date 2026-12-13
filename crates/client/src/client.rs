//! Relay HTTP client used by the desktop app, the CLI harness, and Android.

use kurobar_protocol::{
    crypto::{b64_encode, b64_to_32, http_signature_message, random_bytes, sign_ed25519},
    OpEnvelope,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::config::{DeviceView, SyncConfig};
use super::presence::SealedBlob;

#[derive(Debug, Clone, Deserialize)]
pub struct PairingCreated {
    pub pairing_id: String,
    pub token: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PendingDeviceRaw {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PairingStatusRaw {
    pub pairing_id: String,
    pub status: String,
    pub expires_at: String,
    pub pending_device: Option<PendingDeviceRaw>,
    pub wrapped_key: Option<String>,
    pub wrapped_epoch: Option<i32>,
    pub peer_x25519_pub: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JoinRaw {
    pub device_id: String,
    pub space_id: String,
    pub peer_x25519_pub: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceRaw {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
    pub created_at: String,
    pub last_seen_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl DeviceRaw {
    pub fn into_view(self) -> DeviceView {
        DeviceView {
            id: self.id,
            name: self.name,
            platform: self.platform,
            ed25519_pub: self.ed25519_pub,
            x25519_pub: self.x25519_pub,
            created_at: self.created_at,
            last_seen_at: self.last_seen_at,
            revoked_at: self.revoked_at,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SeqEnvelope {
    pub seq: i64,
    pub envelope: OpEnvelope,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OpsResponse {
    pub ops: Vec<SeqEnvelope>,
    pub next: i64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcceptedOp {
    pub op_id: String,
    pub seq: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UploadResponse {
    pub accepted: Vec<AcceptedOp>,
    pub duplicates: Vec<AcceptedOp>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusRecord {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub kind: String,
    pub nonce: String,
    pub ciphertext: String,
    pub sig: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommandRecord {
    pub seq: i64,
    pub command_id: String,
    pub from_device_id: String,
    pub target_device_id: String,
    pub nonce: String,
    pub ciphertext: String,
    pub sig: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommandsResponse {
    pub commands: Vec<CommandRecord>,
    pub next: i64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WrappedKeyRecord {
    pub epoch: i32,
    pub wrapped_key: String,
    pub from_device_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KeysResponse {
    keys: Vec<WrappedKeyRecord>,
}

pub struct RelayClient {
    http: reqwest::Client,
    relay: String,
    device_id: String,
    ed25519_secret: [u8; 32],
}

impl RelayClient {
    pub fn new(config: &SyncConfig) -> Result<Self, String> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .map_err(|e| e.to_string())?,
            relay: config.relay_url.trim_end_matches('/').to_string(),
            device_id: config.device_id.clone(),
            ed25519_secret: config.ed25519_secret()?,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.relay, path)
    }

    async fn public_post<T: DeserializeOwned>(&self, path: &str, body: Value) -> Result<T, String> {
        let response = self
            .http
            .post(self.url(path))
            .json(&body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        decode(response).await
    }

    async fn public_get<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let response = self
            .http
            .get(self.url(path))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        decode(response).await
    }

    async fn auth_get<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        self.auth_request(reqwest::Method::GET, path, None).await
    }

    async fn auth_post<T: DeserializeOwned>(&self, path: &str, body: Value) -> Result<T, String> {
        self.auth_request(reqwest::Method::POST, path, Some(body))
            .await
    }

    async fn auth_request<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<T, String> {
        let body_bytes = match &body {
            Some(value) => serde_json::to_vec(value).map_err(|e| e.to_string())?,
            None => Vec::new(),
        };
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_secs() as i64)
            .unwrap_or(0);
        let nonce = b64_encode(&random_bytes::<16>());
        let message = http_signature_message(method.as_str(), path, &body_bytes, timestamp, &nonce);
        let signature = b64_encode(&sign_ed25519(&self.ed25519_secret, &message)?);
        let mut request = self
            .http
            .request(method, self.url(path))
            .header("x-kurobar-device", &self.device_id)
            .header("x-kurobar-timestamp", timestamp.to_string())
            .header("x-kurobar-nonce", nonce)
            .header("x-kurobar-signature", signature);
        if !body_bytes.is_empty() {
            request = request
                .header("content-type", "application/json")
                .body(body_bytes);
        }
        let response = request.send().await.map_err(|e| e.to_string())?;
        decode(response).await
    }

    pub async fn create_space(
        &self,
        device_name: &str,
        platform: &str,
        ed25519_public: &[u8; 32],
        x25519_public: &[u8; 32],
    ) -> Result<String, String> {
        let response: Value = self
            .public_post(
                "/v1/spaces",
                json!({
                    "device_id": self.device_id,
                    "device_name": device_name,
                    "platform": platform,
                    "ed25519_pub": b64_encode(ed25519_public),
                    "x25519_pub": b64_encode(x25519_public),
                }),
            )
            .await?;
        response
            .get("space_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "create space response missing space_id".to_string())
    }

    pub async fn create_pairing(&self, space_id: &str) -> Result<PairingCreated, String> {
        self.auth_post(
            &format!("/v1/spaces/{space_id}/pairings"),
            json!({ "ttl_seconds": 120 }),
        )
        .await
    }

    pub async fn pairing_status(
        &self,
        pairing_id: &str,
        token: Option<&str>,
    ) -> Result<PairingStatusRaw, String> {
        match token {
            Some(token) => {
                self.public_get(&format!("/v1/pairings/{pairing_id}?token={token}"))
                    .await
            }
            None => self.auth_get(&format!("/v1/pairings/{pairing_id}")).await,
        }
    }

    pub async fn join_pairing(
        &self,
        pairing_id: &str,
        token: &str,
        device_name: &str,
        platform: &str,
        ed25519_public: &[u8; 32],
        x25519_public: &[u8; 32],
    ) -> Result<JoinRaw, String> {
        self.public_post(
            &format!("/v1/pairings/{pairing_id}/join"),
            json!({
                "token": token,
                "device_id": self.device_id,
                "device_name": device_name,
                "platform": platform,
                "ed25519_pub": b64_encode(ed25519_public),
                "x25519_pub": b64_encode(x25519_public),
            }),
        )
        .await
    }

    pub async fn approve_pairing(&self, pairing_id: &str, wrapped_key: &str) -> Result<(), String> {
        let _: Value = self
            .auth_post(
                &format!("/v1/pairings/{pairing_id}/approve"),
                json!({ "wrapped_key": wrapped_key }),
            )
            .await?;
        Ok(())
    }

    pub async fn devices(&self, space_id: &str) -> Result<Vec<DeviceView>, String> {
        let devices: Vec<DeviceRaw> = self
            .auth_get(&format!("/v1/spaces/{space_id}/devices"))
            .await?;
        Ok(devices.into_iter().map(DeviceRaw::into_view).collect())
    }

    /// Public Ed25519 keys of active (non-revoked) devices in the space.
    pub async fn device_public_keys(
        &self,
        space_id: &str,
    ) -> Result<HashMap<String, [u8; 32]>, String> {
        let mut keys = HashMap::new();
        for device in self.devices(space_id).await? {
            if device.revoked_at.is_some() {
                continue;
            }
            keys.insert(
                device.id,
                b64_to_32(&device.ed25519_pub, "device ed25519 key")?,
            );
        }
        Ok(keys)
    }

    pub async fn revoke_device(&self, space_id: &str, device_id: &str) -> Result<(), String> {
        let _: Value = self
            .auth_post(
                &format!("/v1/spaces/{space_id}/devices/{device_id}/revoke"),
                json!({}),
            )
            .await?;
        Ok(())
    }

    pub async fn post_ops(
        &self,
        space_id: &str,
        ops: &[OpEnvelope],
    ) -> Result<UploadResponse, String> {
        self.auth_post(&format!("/v1/spaces/{space_id}/ops"), json!({ "ops": ops }))
            .await
    }

    pub async fn get_ops(
        &self,
        space_id: &str,
        since: i64,
        limit: i64,
    ) -> Result<OpsResponse, String> {
        self.auth_get(&format!(
            "/v1/spaces/{space_id}/ops?since={since}&limit={limit}"
        ))
        .await
    }

    pub async fn put_status(
        &self,
        space_id: &str,
        kind: &str,
        updated_at: i64,
        blob: &SealedBlob,
    ) -> Result<(), String> {
        let _: Value = self
            .auth_post(
                &format!("/v1/spaces/{space_id}/status"),
                json!({
                    "kind": kind,
                    "updated_at": updated_at,
                    "nonce": blob.nonce,
                    "ciphertext": blob.ciphertext,
                    "sig": blob.sig,
                }),
            )
            .await?;
        Ok(())
    }

    pub async fn statuses(&self, space_id: &str) -> Result<Vec<StatusRecord>, String> {
        self.auth_get(&format!("/v1/spaces/{space_id}/status"))
            .await
    }

    pub async fn post_command(
        &self,
        space_id: &str,
        target_device_id: &str,
        command_id: &str,
        created_at: i64,
        blob: &SealedBlob,
    ) -> Result<i64, String> {
        let response: Value = self
            .auth_post(
                &format!("/v1/spaces/{space_id}/commands"),
                json!({
                    "target_device_id": target_device_id,
                    "command_id": command_id,
                    "created_at": created_at,
                    "nonce": blob.nonce,
                    "ciphertext": blob.ciphertext,
                    "sig": blob.sig,
                }),
            )
            .await?;
        response
            .get("seq")
            .and_then(Value::as_i64)
            .ok_or_else(|| "command response missing seq".to_string())
    }

    pub async fn commands(
        &self,
        space_id: &str,
        since: i64,
        limit: i64,
    ) -> Result<CommandsResponse, String> {
        self.auth_get(&format!(
            "/v1/spaces/{space_id}/commands?since={since}&limit={limit}"
        ))
        .await
    }

    pub async fn keys(&self, space_id: &str) -> Result<Vec<WrappedKeyRecord>, String> {
        let response: KeysResponse = self
            .auth_get(&format!("/v1/spaces/{space_id}/keys"))
            .await?;
        Ok(response.keys)
    }

    pub async fn upload_keys(
        &self,
        space_id: &str,
        epoch: u32,
        keys: &[(String, String)],
    ) -> Result<(), String> {
        let entries: Vec<Value> = keys
            .iter()
            .map(|(device_id, wrapped_key)| {
                json!({ "device_id": device_id, "wrapped_key": wrapped_key })
            })
            .collect();
        let _: Value = self
            .auth_post(
                &format!("/v1/spaces/{space_id}/keys"),
                json!({ "epoch": epoch, "keys": entries }),
            )
            .await?;
        Ok(())
    }
}

async fn decode<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, String> {
    let status = response.status();
    let text = response.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        let message = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|value| {
                value
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or(text);
        return Err(format!("relay error {status}: {message}"));
    }
    if text.trim().is_empty() {
        return serde_json::from_str("null").map_err(|e| e.to_string());
    }
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

pub fn pending_device_public(value: &str) -> Result<[u8; 32], String> {
    b64_to_32(value, "pending x25519 key")
}
