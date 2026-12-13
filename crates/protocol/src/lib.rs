//! Wire types for the KuroBar sync protocol.
//!
//! This crate is deliberately small and dependency-light: it is shared by the
//! desktop app, the Android app, and the relay. The relay must be able to
//! validate envelopes without understanding their plaintext.
//!
//! Protocol v1 is the first authenticated, encrypted relay iteration.

pub mod crypto;

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Current wire version. Bump only on a breaking change.
pub const PROTOCOL_VERSION: u8 = 1;

/// Hard limit for an encoded ciphertext field. The relay also enforces this.
pub const MAX_CIPHERTEXT_BYTES: usize = 96 * 1024;

/// Upper bound for a single op id / entity id / device id string.
pub const MAX_ID_BYTES: usize = 128;

/// Hybrid logical clock: wall clock milliseconds + counter + device tiebreak.
///
/// HLC gives a deterministic total order that survives clock skew. It is used
/// only for merge decisions; relay delivery order is a separate `seq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hlc {
    pub wall_ms: i64,
    pub counter: u32,
    pub device_id: String,
}

impl Hlc {
    pub fn new(wall_ms: i64, counter: u32, device_id: impl Into<String>) -> Self {
        Self {
            wall_ms,
            counter,
            device_id: device_id.into(),
        }
    }

    /// Advance this clock for a local event. `now_ms` should be the current
    /// wall clock; the clock never moves backwards.
    pub fn tick(&mut self, now_ms: i64) {
        if now_ms > self.wall_ms {
            self.wall_ms = now_ms;
            self.counter = 0;
        } else {
            self.counter = self.counter.saturating_add(1);
        }
    }

    /// Merge a remote clock into this one before stamping the next local event.
    pub fn observe(&mut self, remote: &Hlc, now_ms: i64) {
        let max_wall = self.wall_ms.max(remote.wall_ms).max(now_ms);
        if max_wall == self.wall_ms && max_wall == remote.wall_ms {
            self.counter = self.counter.max(remote.counter).saturating_add(1);
        } else if max_wall == self.wall_ms {
            self.counter = self.counter.saturating_add(1);
        } else if max_wall == remote.wall_ms {
            self.wall_ms = remote.wall_ms;
            self.counter = remote.counter.saturating_add(1);
        } else {
            self.wall_ms = max_wall;
            self.counter = 0;
        }
    }
}

impl Ord for Hlc {
    fn cmp(&self, other: &Self) -> Ordering {
        self.wall_ms
            .cmp(&other.wall_ms)
            .then_with(|| self.counter.cmp(&other.counter))
            .then_with(|| self.device_id.cmp(&other.device_id))
    }
}

impl PartialOrd for Hlc {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityType {
    Note,
    Reminder,
    Preference,
}

impl EntityType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Reminder => "reminder",
            Self::Preference => "preference",
        }
    }
}

impl std::str::FromStr for EntityType {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "note" => Ok(Self::Note),
            "reminder" => Ok(Self::Reminder),
            "preference" => Ok(Self::Preference),
            other => Err(format!("unknown entity type: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpKind {
    Upsert,
    Delete,
}

impl OpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upsert => "upsert",
            Self::Delete => "delete",
        }
    }
}

impl std::str::FromStr for OpKind {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "upsert" => Ok(Self::Upsert),
            "delete" => Ok(Self::Delete),
            other => Err(format!("unknown op kind: {other}")),
        }
    }
}

/// An encrypted operation as seen by the relay.
///
/// `ciphertext` and `sig` are opaque to the relay. Everything else is
/// authenticated metadata used for routing, deduplication, and ordering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpEnvelope {
    pub v: u8,
    pub op_id: String,
    pub space_id: String,
    pub device_id: String,
    pub epoch: u32,
    pub entity: EntityType,
    pub entity_id: String,
    pub kind: OpKind,
    pub hlc: Hlc,
    pub created_at: i64,
    pub nonce: String,
    pub ciphertext: String,
    pub sig: String,
}

/// Header fields covered by the encrypted payload's associated data and by the
/// device signature. Keep this stable: adding a field is a protocol change.
#[derive(Debug, Serialize)]
struct OpHeader<'a> {
    v: u8,
    op_id: &'a str,
    space_id: &'a str,
    device_id: &'a str,
    epoch: u32,
    entity: EntityType,
    entity_id: &'a str,
    kind: OpKind,
    hlc: &'a Hlc,
    created_at: i64,
    nonce: &'a str,
}

impl OpEnvelope {
    /// Canonical bytes of the authenticated header. Used as AEAD associated
    /// data and as part of the signature input.
    pub fn header_bytes(&self) -> Result<Vec<u8>, String> {
        let header = OpHeader {
            v: self.v,
            op_id: &self.op_id,
            space_id: &self.space_id,
            device_id: &self.device_id,
            epoch: self.epoch,
            entity: self.entity,
            entity_id: &self.entity_id,
            kind: self.kind,
            hlc: &self.hlc,
            created_at: self.created_at,
            nonce: &self.nonce,
        };
        serde_json::to_vec(&header).map_err(|e| e.to_string())
    }

    /// Cheap structural validation the relay can perform without keys.
    pub fn validate_basic(&self) -> Result<(), String> {
        if self.v != PROTOCOL_VERSION {
            return Err(format!("unsupported protocol version {}", self.v));
        }
        for (name, value) in [
            ("op_id", &self.op_id),
            ("space_id", &self.space_id),
            ("device_id", &self.device_id),
            ("entity_id", &self.entity_id),
            ("nonce", &self.nonce),
            ("sig", &self.sig),
        ] {
            if value.is_empty() {
                return Err(format!("{name} is empty"));
            }
            if value.len() > MAX_ID_BYTES {
                return Err(format!("{name} is too long"));
            }
        }
        if self.ciphertext.is_empty() {
            return Err("ciphertext is empty".into());
        }
        if self.ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err("ciphertext is too large".into());
        }
        if self.created_at <= 0 {
            return Err("created_at must be positive".into());
        }
        if self.hlc.device_id != self.device_id {
            return Err("hlc.device_id must match device_id".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> OpEnvelope {
        OpEnvelope {
            v: PROTOCOL_VERSION,
            op_id: "01JQ8Z6K3M4N5P6Q7R8S9T0V1W".into(),
            space_id: "spc_demo".into(),
            device_id: "dev_desktop".into(),
            epoch: 1,
            entity: EntityType::Note,
            entity_id: "0192f3a4-0000-7000-8000-000000000001".into(),
            kind: OpKind::Upsert,
            hlc: Hlc::new(1_765_670_400_123, 0, "dev_desktop"),
            created_at: 1_765_670_400,
            nonce: "bm9uY2UtZGVtby0yNC1ieXRlcw==".into(),
            ciphertext: "Y2lwaGVydGV4dA==".into(),
            sig: "c2lnbmF0dXJl".into(),
        }
    }

    #[test]
    fn hlc_is_totally_ordered() {
        let a = Hlc::new(100, 0, "a");
        let b = Hlc::new(100, 1, "a");
        let c = Hlc::new(100, 1, "b");
        assert!(a < b);
        assert!(b < c);
        assert_eq!(a.cmp(&a), Ordering::Equal);
    }

    #[test]
    fn hlc_never_moves_backwards() {
        let mut clock = Hlc::new(200, 0, "dev");
        clock.tick(100);
        assert_eq!(clock.wall_ms, 200);
        assert_eq!(clock.counter, 1);
        clock.tick(300);
        assert_eq!(clock.wall_ms, 300);
        assert_eq!(clock.counter, 0);
    }

    #[test]
    fn hlc_observe_advances_past_remote() {
        let mut clock = Hlc::new(100, 0, "a");
        clock.observe(&Hlc::new(100, 5, "b"), 100);
        assert_eq!(clock.wall_ms, 100);
        assert_eq!(clock.counter, 6);

        clock.observe(&Hlc::new(300, 7, "b"), 100);
        assert_eq!(clock.wall_ms, 300);
        assert_eq!(clock.counter, 8);
    }

    #[test]
    fn envelope_roundtrips() {
        let envelope = sample();
        let json = serde_json::to_string(&envelope).unwrap();
        let decoded: OpEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(envelope, decoded);
        assert!(decoded.validate_basic().is_ok());
    }

    #[test]
    fn header_excludes_ciphertext_and_signature() {
        let envelope = sample();
        let header = String::from_utf8(envelope.header_bytes().unwrap()).unwrap();
        assert!(!header.contains(&envelope.ciphertext));
        assert!(!header.contains(&envelope.sig));
        assert!(header.contains(&envelope.op_id));
        assert!(header.contains(&envelope.entity_id));
    }

    #[test]
    fn rejects_bad_envelopes() {
        let mut envelope = sample();
        envelope.v = 99;
        assert!(envelope.validate_basic().is_err());

        let mut envelope = sample();
        envelope.ciphertext.clear();
        assert!(envelope.validate_basic().is_err());

        let mut envelope = sample();
        envelope.hlc.device_id = "someone_else".into();
        assert!(envelope.validate_basic().is_err());
    }
}
