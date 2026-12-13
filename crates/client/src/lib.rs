//! Sync client and engine shared by the KuroBar desktop app and the Android app.
//!
//! - [`config`] holds the per-device sync config and UI status types.
//! - [`client`] is the authenticated relay HTTP client.
//! - [`engine`] pumps the local outbox and applies pulled envelopes.
//! - [`pairing`] implements the QR/manual-code join and host approval flow.
//!
//! The crate has no Tauri dependency so the same code runs on both platforms.

pub mod client;
pub mod config;
pub mod engine;
pub mod pairing;

pub use client::RelayClient;
pub use config::{SyncConfig, SyncReport, SyncStatus};
pub use engine::{SyncEngine, CURSOR_KEY};
pub use pairing::{approve_pending, ensure_host_config, parse_uri, pair_uri, JoinOutcome, JoinSession};
