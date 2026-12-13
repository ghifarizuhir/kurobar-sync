//! Sync client and engine shared by the KuroBar desktop app and the Android app.
//!
//! - [`config`] holds the per-device sync config and UI status types.
//! - [`client`] is the authenticated relay HTTP client.
//! - [`engine`] pumps the local outbox and applies pulled envelopes.
//! - [`pairing`] implements the QR/manual-code join and host approval flow.
//! - [`presence`] seals/opens ephemeral notch status and remote commands.
//!
//! The crate has no Tauri dependency so the same code runs on both platforms.

pub mod client;
pub mod config;
pub mod engine;
pub mod keys;
pub mod pairing;
pub mod presence;

pub use client::RelayClient;
pub use config::{
    install_protector, protection_label, ConfigProtector, EpochKey, SyncConfig, SyncReport,
    SyncStatus, CONFIG_MAGIC,
};
pub use engine::{SyncEngine, CURSOR_KEY};
pub use keys::{rotate_space_key, sync_epoch_keys};
pub use pairing::{
    approve_pending, ensure_host_config, map_pairing_status, pair_uri, JoinOutcome, JoinSession,
    PairUri,
};
pub use presence::{
    open_command, open_status, seal_command, seal_status, MediaStatus, NotchPresence, RemoteAction,
    RemoteCommand, SealedBlob, StatusPayload, VolumeStatus,
};
