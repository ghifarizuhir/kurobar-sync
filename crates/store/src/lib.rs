//! Local SQLite store for KuroBar.
//!
//! This crate owns the schema, migrations, CRUD, reminder parser, and the
//! local sync outbox. It has no Tauri dependency so the desktop app and the
//! Android app can share exactly the same data layer.
//!
//! Sync metadata is written in the same transaction as the entity mutation.
//! The outbox payload is local plaintext JSON; the sync client encrypts it
//! before it leaves the device.

use chrono::{Local, TimeZone};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub use kurobar_protocol::Hlc;

pub const DEVICE_ID_KEY: &str = "device_id";
pub const HLC_WALL_KEY: &str = "hlc_wall";
pub const HLC_COUNTER_KEY: &str = "hlc_counter";
pub const LEGACY_NOTES_MIGRATED_KEY: &str = "legacy_notes_migrated";
pub const INITIAL_OUTBOX_SEEDED_KEY: &str = "initial_outbox_seeded";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteData {
    pub content: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteItem {
    pub id: i64,
    pub uuid: String,
    pub content: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub hlc: Hlc,
    pub origin_device: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReminderItem {
    pub id: i64,
    pub uuid: String,
    pub title: String,
    pub due_at: i64,
    pub formatted_due: String,
    pub status: String,
    pub hlc: Hlc,
    pub origin_device: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShelfItem {
    pub id: i64,
    pub uuid: String,
    pub kind: String,
    pub stored_name: String,
    pub display_name: String,
    pub thumb_name: Option<String>,
    pub mime: Option<String>,
    pub size_bytes: i64,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewShelfItem<'a> {
    pub uuid: &'a str,
    pub kind: &'a str,
    pub stored_name: &'a str,
    pub display_name: &'a str,
    pub thumb_name: Option<&'a str>,
    pub mime: Option<&'a str>,
    pub size_bytes: i64,
    pub width: Option<i64>,
    pub height: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShelfStats {
    pub count: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedReminder {
    pub title: String,
    pub due_at: i64,
    pub formatted_due: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteNotePayload {
    pub content: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteReminderPayload {
    pub title: String,
    pub due_at: i64,
    pub status: String,
    pub created_at: i64,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemotePreferencePayload {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxRow {
    pub op_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub kind: String,
    pub payload_json: String,
    pub hlc: Hlc,
    pub created_at: i64,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn format_unix_hhmm(ts: i64) -> String {
    Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.format("%H:%M").to_string())
        .unwrap_or_else(|| "--:--".to_string())
}

const NOTE_ITEMS_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS note_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid TEXT NOT NULL UNIQUE,
    content TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER,
    hlc_wall INTEGER NOT NULL,
    hlc_counter INTEGER NOT NULL,
    hlc_device TEXT NOT NULL,
    origin_device TEXT NOT NULL
);";

const REMINDERS_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS reminders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    due_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'dismissed')),
    created_at INTEGER NOT NULL,
    notified_at INTEGER,
    deleted_at INTEGER,
    hlc_wall INTEGER NOT NULL,
    hlc_counter INTEGER NOT NULL,
    hlc_device TEXT NOT NULL,
    origin_device TEXT NOT NULL
);";

const SHELF_ITEMS_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS shelf_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('screenshot', 'file')),
    stored_name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    thumb_name TEXT,
    mime TEXT,
    size_bytes INTEGER NOT NULL,
    width INTEGER,
    height INTEGER,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shelf_items_created
    ON shelf_items(created_at DESC);";

const SYNC_TABLES_SQL: &str = "CREATE TABLE IF NOT EXISTS sync_outbox (
    op_id TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    hlc_wall INTEGER NOT NULL,
    hlc_counter INTEGER NOT NULL,
    hlc_device TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    sent_at INTEGER,
    acked_seq INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sync_outbox_pending
    ON sync_outbox(sent_at, created_at);
CREATE TABLE IF NOT EXISTS sync_applied (
    op_id TEXT PRIMARY KEY,
    applied_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sync_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);";

const PREFERENCES_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS preferences (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    hlc_wall INTEGER NOT NULL,
    hlc_counter INTEGER NOT NULL,
    hlc_device TEXT NOT NULL,
    origin_device TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);";

pub fn init_connection(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    let _ = conn.pragma_update(None, "journal_mode", "WAL");
    let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    init_schema(&mut conn, now_unix())?;
    Ok(conn)
}

pub fn init_schema(conn: &mut Connection, now_ts: i64) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            content TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO notes (id, content, updated_at) VALUES (1, '', 0);",
    )
    .map_err(|e| e.to_string())?;

    conn.execute_batch(NOTE_ITEMS_TABLE_SQL)
        .map_err(|e| e.to_string())?;
    conn.execute_batch(REMINDERS_TABLE_SQL)
        .map_err(|e| e.to_string())?;
    conn.execute_batch(SHELF_ITEMS_TABLE_SQL)
        .map_err(|e| e.to_string())?;
    conn.execute_batch(SYNC_TABLES_SQL)
        .map_err(|e| e.to_string())?;
    conn.execute_batch(PREFERENCES_TABLE_SQL)
        .map_err(|e| e.to_string())?;

    let device_id = ensure_device_id(conn)?;
    migrate_note_items(conn, &device_id, now_ts)?;
    migrate_reminders(conn, &device_id, now_ts)?;
    migrate_legacy_notes(conn, &device_id, now_ts)?;
    bump_hlc_floor(conn)?;
    seed_initial_outbox(conn, now_ts)?;
    Ok(())
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| e.to_string())?;
    let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let name: String = row.get(1).map_err(|e| e.to_string())?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn migrate_note_items(conn: &mut Connection, device_id: &str, _now_ts: i64) -> Result<(), String> {
    if table_has_column(conn, "note_items", "uuid")? {
        return Ok(());
    }

    let legacy: Vec<(i64, String, i64, i64)> = {
        let mut stmt = conn
            .prepare("SELECT id, content, created_at, updated_at FROM note_items ORDER BY id")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };

    {
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        tx.execute_batch(
            "DROP TABLE IF EXISTS note_items_legacy;
             ALTER TABLE note_items RENAME TO note_items_legacy;",
        )
        .map_err(|e| e.to_string())?;
        tx.execute_batch(NOTE_ITEMS_TABLE_SQL)
            .map_err(|e| e.to_string())?;
        for (id, content, created_at, updated_at) in legacy {
            let uuid = Uuid::now_v7().to_string();
            let hlc = Hlc::new(updated_at.max(0).saturating_mul(1000), 0, device_id);
            tx.execute(
                "INSERT INTO note_items
                    (id, uuid, content, created_at, updated_at, deleted_at,
                     hlc_wall, hlc_counter, hlc_device, origin_device)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9)",
                params![
                    id,
                    uuid,
                    content,
                    created_at,
                    updated_at,
                    hlc.wall_ms,
                    hlc.counter,
                    hlc.device_id,
                    device_id
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.execute_batch("DROP TABLE note_items_legacy;")
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
    }

    Ok(())
}

fn migrate_reminders(conn: &mut Connection, device_id: &str, now_ts: i64) -> Result<(), String> {
    if table_has_column(conn, "reminders", "uuid")? {
        return Ok(());
    }

    let legacy: Vec<(i64, String, i64, String, i64)> = {
        let mut stmt = conn
            .prepare("SELECT id, title, due_at, status, created_at FROM reminders ORDER BY id")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };

    {
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        tx.execute_batch(
            "DROP TABLE IF EXISTS reminders_legacy;
             ALTER TABLE reminders RENAME TO reminders_legacy;",
        )
        .map_err(|e| e.to_string())?;
        tx.execute_batch(REMINDERS_TABLE_SQL)
            .map_err(|e| e.to_string())?;
        for (id, title, due_at, status, created_at) in legacy {
            let was_due = status == "due";
            let status = if was_due {
                "active"
            } else if status == "dismissed" {
                "dismissed"
            } else {
                "active"
            };
            let notified_at = if was_due { Some(now_ts) } else { None };
            let uuid = Uuid::now_v7().to_string();
            let hlc = Hlc::new(created_at.max(0).saturating_mul(1000), 0, device_id);
            tx.execute(
                "INSERT INTO reminders
                    (id, uuid, title, due_at, status, created_at, notified_at,
                     deleted_at, hlc_wall, hlc_counter, hlc_device, origin_device)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9, ?10, ?11)",
                params![
                    id,
                    uuid,
                    title,
                    due_at,
                    status,
                    created_at,
                    notified_at,
                    hlc.wall_ms,
                    hlc.counter,
                    hlc.device_id,
                    device_id
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.execute_batch("DROP TABLE reminders_legacy;")
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
    }

    Ok(())
}

fn migrate_legacy_notes(conn: &mut Connection, device_id: &str, now_ts: i64) -> Result<(), String> {
    if get_state(conn, LEGACY_NOTES_MIGRATED_KEY)?.is_some() {
        return Ok(());
    }

    let item_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM note_items", [], |row| row.get(0))
        .map_err(|e| e.to_string())?;

    if item_count == 0 {
        let legacy = conn
            .query_row(
                "SELECT content, updated_at FROM notes WHERE id = 1",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        if let Some((content, updated_at)) = legacy {
            let ts = if updated_at > 0 { updated_at } else { now_ts };
            let lines: Vec<String> = content
                .lines()
                .map(|line| {
                    line.trim()
                        .trim_start_matches(['•', '-', '*'])
                        .trim()
                        .to_string()
                })
                .filter(|line| !line.is_empty())
                .collect();
            if !lines.is_empty() {
                let tx = conn.transaction().map_err(|e| e.to_string())?;
                for (index, line) in lines.into_iter().enumerate() {
                    let hlc = Hlc::new(ts.saturating_mul(1000), index as u32, device_id);
                    tx.execute(
                        "INSERT INTO note_items
                            (uuid, content, created_at, updated_at, deleted_at,
                             hlc_wall, hlc_counter, hlc_device, origin_device)
                         VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8)",
                        params![
                            Uuid::now_v7().to_string(),
                            line,
                            ts,
                            ts,
                            hlc.wall_ms,
                            hlc.counter,
                            hlc.device_id,
                            device_id
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                }
                tx.commit().map_err(|e| e.to_string())?;
            }
        }
    }

    set_state(conn, LEGACY_NOTES_MIGRATED_KEY, "1")?;
    Ok(())
}

type NoteSeedRow = (String, String, i64, i64, i64, u32, String);
type ReminderSeedRow = (String, String, i64, String, i64, i64, u32, String);

fn seed_initial_outbox(conn: &mut Connection, now_ts: i64) -> Result<(), String> {
    if get_state(conn, INITIAL_OUTBOX_SEEDED_KEY)?.is_some() {
        return Ok(());
    }

    let tx = conn.transaction().map_err(|e| e.to_string())?;

    let notes: Vec<NoteSeedRow> = {
        let mut stmt = tx
            .prepare(
                "SELECT uuid, content, created_at, updated_at, hlc_wall, hlc_counter, hlc_device
                 FROM note_items WHERE deleted_at IS NULL",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)? as u32,
                    row.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };

    for (uuid, content, created_at, updated_at, wall, counter, device) in notes {
        let hlc = Hlc::new(wall, counter, device);
        let payload = serde_json::json!({
            "content": content,
            "created_at": created_at,
            "updated_at": updated_at,
            "deleted": false,
        });
        enqueue_op(&tx, "note", &uuid, "upsert", payload, &hlc, now_ts)?;
    }

    let reminders: Vec<ReminderSeedRow> = {
        let mut stmt = tx
            .prepare(
                "SELECT uuid, title, due_at, status, created_at, hlc_wall, hlc_counter, hlc_device
                 FROM reminders WHERE deleted_at IS NULL",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)? as u32,
                    row.get::<_, String>(7)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };

    for (uuid, title, due_at, status, created_at, wall, counter, device) in reminders {
        let hlc = Hlc::new(wall, counter, device);
        let payload = serde_json::json!({
            "title": title,
            "due_at": due_at,
            "status": status,
            "created_at": created_at,
            "deleted": false,
        });
        enqueue_op(&tx, "reminder", &uuid, "upsert", payload, &hlc, now_ts)?;
    }

    tx.execute(
        "INSERT INTO sync_state (key, value) VALUES (?1, '1')
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![INITIAL_OUTBOX_SEEDED_KEY],
    )
    .map_err(|e| e.to_string())?;

    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn get_state(conn: &Connection, key: &str) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT value FROM sync_state WHERE key = ?1",
        params![key],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(|e| e.to_string())
}

pub fn set_state(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO sync_state (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn get_state_i64(conn: &Connection, key: &str) -> Result<Option<i64>, String> {
    Ok(get_state(conn, key)?.and_then(|value| value.parse::<i64>().ok()))
}

fn get_state_u32(conn: &Connection, key: &str) -> Result<Option<u32>, String> {
    Ok(get_state(conn, key)?.and_then(|value| value.parse::<u32>().ok()))
}

pub fn ensure_device_id(conn: &Connection) -> Result<String, String> {
    if let Some(device_id) = get_state(conn, DEVICE_ID_KEY)? {
        if !device_id.trim().is_empty() {
            return Ok(device_id);
        }
    }
    let device_id = format!("dev_{}", Uuid::now_v7());
    set_state(conn, DEVICE_ID_KEY, &device_id)?;
    Ok(device_id)
}

/// Give this database a fresh device identity.
///
/// Unpairing uses this so a device that was revoked (or already registered)
/// can join a space again instead of hitting `device already exists`.
pub fn reset_device_id(conn: &Connection) -> Result<String, String> {
    let device_id = format!("dev_{}", Uuid::now_v7());
    set_state(conn, DEVICE_ID_KEY, &device_id)?;
    Ok(device_id)
}

pub fn next_hlc(conn: &Connection, now_ms: i64) -> Result<Hlc, String> {
    let device_id = ensure_device_id(conn)?;
    let mut hlc = Hlc::new(
        get_state_i64(conn, HLC_WALL_KEY)?.unwrap_or(0),
        get_state_u32(conn, HLC_COUNTER_KEY)?.unwrap_or(0),
        device_id,
    );
    hlc.tick(now_ms);
    set_state(conn, HLC_WALL_KEY, &hlc.wall_ms.to_string())?;
    set_state(conn, HLC_COUNTER_KEY, &hlc.counter.to_string())?;
    Ok(hlc)
}

fn max_entity_hlc(conn: &Connection) -> Result<Option<Hlc>, String> {
    let mut max: Option<Hlc> = None;
    for table in ["note_items", "reminders"] {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT hlc_wall, hlc_counter, hlc_device FROM {table}
                 ORDER BY hlc_wall DESC, hlc_counter DESC, hlc_device DESC LIMIT 1"
            ))
            .map_err(|e| e.to_string())?;
        let row = stmt
            .query_row([], |row| {
                Ok(Hlc::new(
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)? as u32,
                    row.get::<_, String>(2)?,
                ))
            })
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(candidate) = row {
            if max
                .as_ref()
                .map(|current| candidate > *current)
                .unwrap_or(true)
            {
                max = Some(candidate);
            }
        }
    }
    Ok(max)
}

fn bump_hlc_floor(conn: &Connection) -> Result<(), String> {
    let Some(floor) = max_entity_hlc(conn)? else {
        return Ok(());
    };
    let current = Hlc::new(
        get_state_i64(conn, HLC_WALL_KEY)?.unwrap_or(0),
        get_state_u32(conn, HLC_COUNTER_KEY)?.unwrap_or(0),
        ensure_device_id(conn)?,
    );
    if floor > current {
        set_state(conn, HLC_WALL_KEY, &floor.wall_ms.to_string())?;
        set_state(conn, HLC_COUNTER_KEY, &floor.counter.to_string())?;
    }
    Ok(())
}

fn enqueue_op(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    kind: &str,
    payload: serde_json::Value,
    hlc: &Hlc,
    now_ts: i64,
) -> Result<(), String> {
    conn.execute(
        "INSERT INTO sync_outbox
            (op_id, entity_type, entity_id, kind, payload_json,
             hlc_wall, hlc_counter, hlc_device, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            Uuid::now_v7().to_string(),
            entity_type,
            entity_id,
            kind,
            payload.to_string(),
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            now_ts
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn list_pending_outbox_db(conn: &Connection) -> Result<Vec<OutboxRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT op_id, entity_type, entity_id, kind, payload_json,
                    hlc_wall, hlc_counter, hlc_device, created_at
             FROM sync_outbox
             WHERE sent_at IS NULL
             ORDER BY created_at ASC, rowid ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(OutboxRow {
                op_id: row.get(0)?,
                entity_type: row.get(1)?,
                entity_id: row.get(2)?,
                kind: row.get(3)?,
                payload_json: row.get(4)?,
                hlc: Hlc::new(
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)? as u32,
                    row.get::<_, String>(7)?,
                ),
                created_at: row.get(8)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn mark_outbox_sent_db(conn: &Connection, op_id: &str, now_ts: i64) -> Result<(), String> {
    conn.execute(
        "UPDATE sync_outbox SET sent_at = ?1 WHERE op_id = ?2",
        params![now_ts, op_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn mark_outbox_acked_db(conn: &Connection, op_id: &str, seq: i64) -> Result<(), String> {
    conn.execute(
        "UPDATE sync_outbox SET acked_seq = ?1 WHERE op_id = ?2",
        params![seq, op_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn record_applied_op(conn: &Connection, op_id: &str, now_ts: i64) -> Result<(), String> {
    conn.execute(
        "INSERT OR IGNORE INTO sync_applied (op_id, applied_at) VALUES (?1, ?2)",
        params![op_id, now_ts],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn get_note_db(conn: &Connection) -> Result<NoteData, String> {
    conn.query_row(
        "SELECT content, updated_at FROM notes WHERE id = 1",
        [],
        |row| {
            Ok(NoteData {
                content: row.get(0)?,
                updated_at: row.get(1)?,
            })
        },
    )
    .map_err(|e| e.to_string())
}

pub fn save_note_db(conn: &Connection, content: &str, now_ts: i64) -> Result<NoteData, String> {
    conn.execute(
        "UPDATE notes SET content = ?1, updated_at = ?2 WHERE id = 1",
        params![content, now_ts],
    )
    .map_err(|e| e.to_string())?;
    Ok(NoteData {
        content: content.to_string(),
        updated_at: now_ts,
    })
}

fn row_to_note(row: &rusqlite::Row<'_>) -> rusqlite::Result<NoteItem> {
    Ok(NoteItem {
        id: row.get(0)?,
        uuid: row.get(1)?,
        content: row.get(2)?,
        created_at: row.get(3)?,
        updated_at: row.get(4)?,
        hlc: Hlc::new(
            row.get::<_, i64>(5)?,
            row.get::<_, i64>(6)? as u32,
            row.get::<_, String>(7)?,
        ),
        origin_device: row.get(8)?,
    })
}

pub fn list_notes_db(conn: &Connection) -> Result<Vec<NoteItem>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, uuid, content, created_at, updated_at,
                    hlc_wall, hlc_counter, hlc_device, origin_device
             FROM note_items
             WHERE deleted_at IS NULL
             ORDER BY updated_at DESC, id DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], row_to_note).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn add_note_item_db(
    conn: &mut Connection,
    content: &str,
    now_ts: i64,
) -> Result<NoteItem, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("Enter some text for the note.".into());
    }

    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let hlc = next_hlc(&tx, now_ts.saturating_mul(1000))?;
    let uuid = Uuid::now_v7().to_string();
    tx.execute(
        "INSERT INTO note_items
            (uuid, content, created_at, updated_at, deleted_at,
             hlc_wall, hlc_counter, hlc_device, origin_device)
         VALUES (?1, ?2, ?3, ?3, NULL, ?4, ?5, ?6, ?7)",
        params![
            uuid,
            trimmed,
            now_ts,
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            hlc.device_id
        ],
    )
    .map_err(|e| e.to_string())?;
    let id = tx.last_insert_rowid();
    let payload = serde_json::json!({
        "content": trimmed,
        "created_at": now_ts,
        "updated_at": now_ts,
        "deleted": false,
    });
    enqueue_op(&tx, "note", &uuid, "upsert", payload, &hlc, now_ts)?;
    tx.commit().map_err(|e| e.to_string())?;

    Ok(NoteItem {
        id,
        uuid,
        content: trimmed.to_string(),
        created_at: now_ts,
        updated_at: now_ts,
        hlc,
        origin_device: ensure_device_id(conn)?,
    })
}

pub fn update_note_item_db(
    conn: &mut Connection,
    id: i64,
    content: &str,
    now_ts: i64,
) -> Result<NoteItem, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("Enter some text for the note.".into());
    }

    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let (uuid, created_at): (String, i64) = tx
        .query_row(
            "SELECT uuid, created_at FROM note_items
             WHERE id = ?1 AND deleted_at IS NULL",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Note not found".to_string())?;

    let hlc = next_hlc(&tx, now_ts.saturating_mul(1000))?;
    tx.execute(
        "UPDATE note_items
         SET content = ?1, updated_at = ?2, hlc_wall = ?3, hlc_counter = ?4,
             hlc_device = ?5, origin_device = ?6
         WHERE id = ?7",
        params![
            trimmed,
            now_ts,
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            hlc.device_id,
            id
        ],
    )
    .map_err(|e| e.to_string())?;

    let payload = serde_json::json!({
        "content": trimmed,
        "created_at": created_at,
        "updated_at": now_ts,
        "deleted": false,
    });
    enqueue_op(&tx, "note", &uuid, "upsert", payload, &hlc, now_ts)?;
    tx.commit().map_err(|e| e.to_string())?;

    Ok(NoteItem {
        id,
        uuid,
        content: trimmed.to_string(),
        created_at,
        updated_at: now_ts,
        hlc,
        origin_device: ensure_device_id(conn)?,
    })
}

pub fn delete_note_item_db(conn: &mut Connection, id: i64, now_ts: i64) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let (uuid, content, created_at, updated_at): (String, String, i64, i64) = tx
        .query_row(
            "SELECT uuid, content, created_at, updated_at FROM note_items
             WHERE id = ?1 AND deleted_at IS NULL",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Note not found".to_string())?;

    let hlc = next_hlc(&tx, now_ts.saturating_mul(1000))?;
    tx.execute(
        "UPDATE note_items
         SET deleted_at = ?1, hlc_wall = ?2, hlc_counter = ?3,
             hlc_device = ?4, origin_device = ?5
         WHERE id = ?6",
        params![
            now_ts,
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            hlc.device_id,
            id
        ],
    )
    .map_err(|e| e.to_string())?;

    let payload = serde_json::json!({
        "content": content,
        "created_at": created_at,
        "updated_at": updated_at,
        "deleted": true,
    });
    enqueue_op(&tx, "note", &uuid, "delete", payload, &hlc, now_ts)?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

fn row_to_reminder(row: &rusqlite::Row<'_>, now_ts: i64) -> rusqlite::Result<ReminderItem> {
    let due_at: i64 = row.get(3)?;
    let stored_status: String = row.get(4)?;
    let status = if stored_status == "active" && due_at <= now_ts {
        "due".to_string()
    } else {
        stored_status
    };
    Ok(ReminderItem {
        id: row.get(0)?,
        uuid: row.get(1)?,
        title: row.get(2)?,
        due_at,
        formatted_due: format_unix_hhmm(due_at),
        status,
        hlc: Hlc::new(
            row.get::<_, i64>(5)?,
            row.get::<_, i64>(6)? as u32,
            row.get::<_, String>(7)?,
        ),
        origin_device: row.get(8)?,
    })
}

pub fn list_reminders_db(conn: &Connection, now_ts: i64) -> Result<Vec<ReminderItem>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, uuid, title, due_at, status,
                    hlc_wall, hlc_counter, hlc_device, origin_device
             FROM reminders
             WHERE status = 'active' AND deleted_at IS NULL
             ORDER BY due_at ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| row_to_reminder(row, now_ts))
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn add_reminder_db(
    conn: &mut Connection,
    input: &str,
    now_ts: i64,
) -> Result<ReminderItem, String> {
    let parsed = parse_reminder_input(input, now_ts)?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let hlc = next_hlc(&tx, now_ts.saturating_mul(1000))?;
    let uuid = Uuid::now_v7().to_string();
    tx.execute(
        "INSERT INTO reminders
            (uuid, title, due_at, status, created_at, notified_at, deleted_at,
             hlc_wall, hlc_counter, hlc_device, origin_device)
         VALUES (?1, ?2, ?3, 'active', ?4, NULL, NULL, ?5, ?6, ?7, ?8)",
        params![
            uuid,
            parsed.title,
            parsed.due_at,
            now_ts,
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            hlc.device_id
        ],
    )
    .map_err(|e| e.to_string())?;
    let id = tx.last_insert_rowid();
    let payload = serde_json::json!({
        "title": parsed.title,
        "due_at": parsed.due_at,
        "status": "active",
        "created_at": now_ts,
        "deleted": false,
    });
    enqueue_op(&tx, "reminder", &uuid, "upsert", payload, &hlc, now_ts)?;
    tx.commit().map_err(|e| e.to_string())?;

    let status = if parsed.due_at <= now_ts {
        "due"
    } else {
        "active"
    };
    Ok(ReminderItem {
        id,
        uuid,
        title: parsed.title,
        due_at: parsed.due_at,
        formatted_due: parsed.formatted_due,
        status: status.to_string(),
        hlc,
        origin_device: ensure_device_id(conn)?,
    })
}

pub fn snooze_reminder_db(
    conn: &mut Connection,
    id: i64,
    minutes: i64,
    now_ts: i64,
) -> Result<(), String> {
    let new_due = now_ts + minutes * 60;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let (uuid, title, created_at): (String, String, i64) = tx
        .query_row(
            "SELECT uuid, title, created_at FROM reminders
             WHERE id = ?1 AND deleted_at IS NULL",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "This reminder is no longer available.".to_string())?;

    let hlc = next_hlc(&tx, now_ts.saturating_mul(1000))?;
    tx.execute(
        "UPDATE reminders
         SET due_at = ?1, status = 'active', notified_at = NULL,
             hlc_wall = ?2, hlc_counter = ?3, hlc_device = ?4, origin_device = ?5
         WHERE id = ?6",
        params![
            new_due,
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            hlc.device_id,
            id
        ],
    )
    .map_err(|e| e.to_string())?;

    let payload = serde_json::json!({
        "title": title,
        "due_at": new_due,
        "status": "active",
        "created_at": created_at,
        "deleted": false,
    });
    enqueue_op(&tx, "reminder", &uuid, "upsert", payload, &hlc, now_ts)?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn restore_reminder_db(conn: &mut Connection, id: i64, now_ts: i64) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let (uuid, title, due_at, created_at, status): (String, String, i64, i64, String) = tx
        .query_row(
            "SELECT uuid, title, due_at, created_at, status FROM reminders
             WHERE id = ?1 AND deleted_at IS NULL",
            params![id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "This reminder is no longer available.".to_string())?;

    if status == "active" {
        return Ok(());
    }

    let hlc = next_hlc(&tx, now_ts.saturating_mul(1000))?;
    tx.execute(
        "UPDATE reminders
         SET status = 'active', notified_at = NULL, hlc_wall = ?1, hlc_counter = ?2,
             hlc_device = ?3, origin_device = ?4
         WHERE id = ?5",
        params![hlc.wall_ms, hlc.counter, hlc.device_id, hlc.device_id, id],
    )
    .map_err(|e| e.to_string())?;

    let payload = serde_json::json!({
        "title": title,
        "due_at": due_at,
        "status": "active",
        "created_at": created_at,
        "deleted": false,
    });
    enqueue_op(&tx, "reminder", &uuid, "upsert", payload, &hlc, now_ts)?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn dismiss_reminder_db(conn: &mut Connection, id: i64, now_ts: i64) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let (uuid, title, due_at, created_at): (String, String, i64, i64) = tx
        .query_row(
            "SELECT uuid, title, due_at, created_at FROM reminders
             WHERE id = ?1 AND deleted_at IS NULL",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "This reminder is no longer available.".to_string())?;

    let hlc = next_hlc(&tx, now_ts.saturating_mul(1000))?;
    tx.execute(
        "UPDATE reminders
         SET status = 'dismissed', hlc_wall = ?1, hlc_counter = ?2,
             hlc_device = ?3, origin_device = ?4
         WHERE id = ?5",
        params![hlc.wall_ms, hlc.counter, hlc.device_id, hlc.device_id, id],
    )
    .map_err(|e| e.to_string())?;

    let payload = serde_json::json!({
        "title": title,
        "due_at": due_at,
        "status": "dismissed",
        "created_at": created_at,
        "deleted": false,
    });
    enqueue_op(&tx, "reminder", &uuid, "upsert", payload, &hlc, now_ts)?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn collect_due_reminders_db(
    conn: &Connection,
    now_ts: i64,
) -> Result<Vec<ReminderItem>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, uuid, title, due_at, status,
                    hlc_wall, hlc_counter, hlc_device, origin_device
             FROM reminders
             WHERE status = 'active' AND deleted_at IS NULL
               AND notified_at IS NULL AND due_at <= ?1
             ORDER BY due_at ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![now_ts], |row| row_to_reminder(row, now_ts))
        .map_err(|e| e.to_string())?;
    let mut due = Vec::new();
    for row in rows {
        due.push(row.map_err(|e| e.to_string())?);
    }

    for item in &due {
        conn.execute(
            "UPDATE reminders SET notified_at = ?1 WHERE id = ?2",
            params![now_ts, item.id],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(due)
}

pub fn get_preference_db(conn: &Connection, key: &str) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT value FROM preferences WHERE key = ?1",
        params![key],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(|e| e.to_string())
}

pub fn set_preference_db(
    conn: &mut Connection,
    key: &str,
    value: &str,
    now_ts: i64,
) -> Result<(), String> {
    if key.trim().is_empty() {
        return Err("Preference key cannot be empty".into());
    }
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let hlc = next_hlc(&tx, now_ts.saturating_mul(1000))?;
    let device_id = ensure_device_id(&tx)?;
    tx.execute(
        "INSERT INTO preferences
            (key, value, hlc_wall, hlc_counter, hlc_device, origin_device, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            hlc_wall = excluded.hlc_wall,
            hlc_counter = excluded.hlc_counter,
            hlc_device = excluded.hlc_device,
            origin_device = excluded.origin_device,
            updated_at = excluded.updated_at",
        params![
            key,
            value,
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            device_id,
            now_ts
        ],
    )
    .map_err(|e| e.to_string())?;
    let payload = serde_json::json!({ "key": key, "value": value });
    enqueue_op(&tx, "preference", key, "upsert", payload, &hlc, now_ts)?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

/// Parses natural-language reminders in English or Indonesian such as:
/// - "20 min laundry" / "in 5 minutes drink water" / "5 menit lagi minum air"
/// - "14:30 dentist" / "jam 14:30 rapat"
pub fn apply_remote_note_db(
    conn: &mut Connection,
    uuid: &str,
    payload: &RemoteNotePayload,
    hlc: &Hlc,
    origin_device: &str,
) -> Result<bool, String> {
    let existing: Option<(i64, i64, String)> = conn
        .query_row(
            "SELECT hlc_wall, hlc_counter, hlc_device FROM note_items WHERE uuid = ?1",
            params![uuid],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|e| e.to_string())?;

    if let Some((wall, counter, device)) = existing {
        let local = Hlc::new(wall, counter as u32, device);
        if hlc <= &local {
            return Ok(false);
        }
    }

    let deleted_at = if payload.deleted {
        Some((hlc.wall_ms / 1000).max(0))
    } else {
        None
    };
    conn.execute(
        "INSERT INTO note_items
            (uuid, content, created_at, updated_at, deleted_at,
             hlc_wall, hlc_counter, hlc_device, origin_device)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(uuid) DO UPDATE SET
            content = excluded.content,
            created_at = excluded.created_at,
            updated_at = excluded.updated_at,
            deleted_at = excluded.deleted_at,
            hlc_wall = excluded.hlc_wall,
            hlc_counter = excluded.hlc_counter,
            hlc_device = excluded.hlc_device,
            origin_device = excluded.origin_device",
        params![
            uuid,
            payload.content,
            payload.created_at,
            payload.updated_at,
            deleted_at,
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            origin_device
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(true)
}

pub fn apply_remote_reminder_db(
    conn: &mut Connection,
    uuid: &str,
    payload: &RemoteReminderPayload,
    hlc: &Hlc,
    origin_device: &str,
) -> Result<bool, String> {
    let existing: Option<(i64, i64, String, i64, Option<i64>)> = conn
        .query_row(
            "SELECT hlc_wall, hlc_counter, hlc_device, due_at, notified_at
             FROM reminders WHERE uuid = ?1",
            params![uuid],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(|e| e.to_string())?;

    if let Some((wall, counter, device, _, _)) = &existing {
        let local = Hlc::new(*wall, *counter as u32, device.clone());
        if hlc <= &local {
            return Ok(false);
        }
    }

    let status = if payload.status == "dismissed" {
        "dismissed"
    } else {
        "active"
    };
    let notified_at = match &existing {
        Some((_, _, _, due_at, notified)) if *due_at == payload.due_at && status == "active" => {
            *notified
        }
        _ => None,
    };
    let deleted_at = if payload.deleted {
        Some((hlc.wall_ms / 1000).max(0))
    } else {
        None
    };

    conn.execute(
        "INSERT INTO reminders
            (uuid, title, due_at, status, created_at, notified_at, deleted_at,
             hlc_wall, hlc_counter, hlc_device, origin_device)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(uuid) DO UPDATE SET
            title = excluded.title,
            due_at = excluded.due_at,
            status = excluded.status,
            created_at = excluded.created_at,
            notified_at = excluded.notified_at,
            deleted_at = excluded.deleted_at,
            hlc_wall = excluded.hlc_wall,
            hlc_counter = excluded.hlc_counter,
            hlc_device = excluded.hlc_device,
            origin_device = excluded.origin_device",
        params![
            uuid,
            payload.title,
            payload.due_at,
            status,
            payload.created_at,
            notified_at,
            deleted_at,
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            origin_device
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(true)
}

pub fn apply_remote_preference_db(
    conn: &mut Connection,
    payload: &RemotePreferencePayload,
    hlc: &Hlc,
    origin_device: &str,
    now_ts: i64,
) -> Result<bool, String> {
    if payload.key.trim().is_empty() {
        return Err("remote preference key is empty".into());
    }
    let existing: Option<(i64, i64, String)> = conn
        .query_row(
            "SELECT hlc_wall, hlc_counter, hlc_device FROM preferences WHERE key = ?1",
            params![payload.key],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some((wall, counter, device)) = existing {
        let local = Hlc::new(wall, counter as u32, device);
        if hlc <= &local {
            return Ok(false);
        }
    }
    conn.execute(
        "INSERT INTO preferences
            (key, value, hlc_wall, hlc_counter, hlc_device, origin_device, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            hlc_wall = excluded.hlc_wall,
            hlc_counter = excluded.hlc_counter,
            hlc_device = excluded.hlc_device,
            origin_device = excluded.origin_device,
            updated_at = excluded.updated_at",
        params![
            payload.key,
            payload.value,
            hlc.wall_ms,
            hlc.counter,
            hlc.device_id,
            origin_device,
            now_ts
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(true)
}

/// Parses natural-language reminders in English or Indonesian such as:
/// - "20 min laundry" / "in 5 minutes drink water" / "5 menit lagi minum air"
/// - "14:30 dentist" / "jam 14:30 rapat"
pub fn parse_reminder_input(input: &str, now_ts: i64) -> Result<ParsedReminder, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(
            "Enter a time and reminder, for example \"20 min review\" or \"14:30 meeting\".".into(),
        );
    }

    let raw_tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let skip_first = matches!(
        raw_tokens.first().map(|s| s.to_lowercase()).as_deref(),
        Some("in" | "jam" | "pukul" | "at" | "dalam")
    );
    let tokens: &[&str] = if skip_first && raw_tokens.len() > 1 {
        &raw_tokens[1..]
    } else {
        &raw_tokens
    };

    if let Some((offset_secs, mut consumed)) = try_parse_relative(tokens) {
        if tokens
            .get(consumed)
            .map(|s| matches!(s.to_lowercase().as_str(), "lagi" | "from" | "to"))
            .unwrap_or(false)
        {
            consumed += 1;
        }
        let title = tokens[consumed..].join(" ").trim().to_string();
        if title.is_empty() {
            return Err("Add a reminder title after the duration, for example \"20 min review\".".into());
        }
        let due_at = now_ts + offset_secs;
        return Ok(ParsedReminder {
            title,
            due_at,
            formatted_due: format_unix_hhmm(due_at),
        });
    }

    if let Some(due_at) = try_parse_hhmm(tokens[0], now_ts) {
        let title = tokens[1..].join(" ").trim().to_string();
        if title.is_empty() {
            return Err("Add a reminder title after the time, for example \"14:30 meeting\".".into());
        }
        return Ok(ParsedReminder {
            title,
            due_at,
            formatted_due: format_unix_hhmm(due_at),
        });
    }

    Err("Format: \"20 min review\", \"5 menit lagi minum air\", or \"14:30 meeting\".".into())
}

fn try_parse_relative(tokens: &[&str]) -> Option<(i64, usize)> {
    let first = tokens.first()?.to_lowercase();
    if first.len() >= 2 {
        let (num_part, unit) = first.split_at(first.len() - 1);
        if let Ok(val) = num_part.parse::<i64>() {
            if val > 0 {
                let mult = match unit {
                    "m" => Some(60),
                    "h" => Some(3600),
                    "s" => Some(1),
                    _ => None,
                };
                if let Some(m) = mult {
                    return Some((val * m, 1));
                }
            }
        }
    }
    if tokens.len() >= 2 {
        if let Ok(val) = tokens[0].parse::<i64>() {
            if val > 0 {
                let unit = tokens[1].to_lowercase();
                let mult = match unit.as_str() {
                    "m" | "min" | "mins" | "minute" | "minutes" | "menit" => Some(60),
                    "h" | "hr" | "hrs" | "hour" | "hours" | "jam" => Some(3600),
                    "s" | "sec" | "secs" | "second" | "seconds" | "detik" => Some(1),
                    _ => None,
                };
                if let Some(m) = mult {
                    return Some((val * m, 2));
                }
            }
        }
    }
    None
}

fn try_parse_hhmm(token: &str, now_ts: i64) -> Option<i64> {
    let (h_str, m_str) = token.split_once(':')?;
    let hour: u32 = h_str.parse().ok()?;
    let min: u32 = m_str.parse().ok()?;
    if hour > 23 || min > 59 {
        return None;
    }
    let now_dt = Local.timestamp_opt(now_ts, 0).single()?;
    let today_target = now_dt
        .date_naive()
        .and_hms_opt(hour, min, 0)?
        .and_local_timezone(Local)
        .single()?;
    let mut target_ts = today_target.timestamp();
    if target_ts <= now_ts {
        target_ts += 86_400;
    }
    Some(target_ts)
}

fn validate_shelf_kind(kind: &str) -> Result<(), String> {
    match kind {
        "screenshot" | "file" => Ok(()),
        _ => Err(format!("Unsupported shelf item kind: {kind}")),
    }
}

fn row_to_shelf_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<ShelfItem> {
    Ok(ShelfItem {
        id: row.get(0)?,
        uuid: row.get(1)?,
        kind: row.get(2)?,
        stored_name: row.get(3)?,
        display_name: row.get(4)?,
        thumb_name: row.get(5)?,
        mime: row.get(6)?,
        size_bytes: row.get(7)?,
        width: row.get(8)?,
        height: row.get(9)?,
        created_at: row.get(10)?,
    })
}

pub fn add_shelf_item_db(
    conn: &Connection,
    item: &NewShelfItem<'_>,
    now_ts: i64,
) -> Result<ShelfItem, String> {
    validate_shelf_kind(item.kind)?;
    conn.execute(
        "INSERT INTO shelf_items
            (uuid, kind, stored_name, display_name, thumb_name, mime,
             size_bytes, width, height, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            item.uuid,
            item.kind,
            item.stored_name,
            item.display_name,
            item.thumb_name,
            item.mime,
            item.size_bytes,
            item.width,
            item.height,
            now_ts
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(ShelfItem {
        id: conn.last_insert_rowid(),
        uuid: item.uuid.to_string(),
        kind: item.kind.to_string(),
        stored_name: item.stored_name.to_string(),
        display_name: item.display_name.to_string(),
        thumb_name: item.thumb_name.map(ToString::to_string),
        mime: item.mime.map(ToString::to_string),
        size_bytes: item.size_bytes,
        width: item.width,
        height: item.height,
        created_at: now_ts,
    })
}

pub fn add_shelf_items_db(
    conn: &mut Connection,
    items: &[NewShelfItem<'_>],
    now_ts: i64,
) -> Result<Vec<ShelfItem>, String> {
    for item in items {
        validate_shelf_kind(item.kind)?;
    }
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let mut added = Vec::with_capacity(items.len());
    for item in items {
        tx.execute(
            "INSERT INTO shelf_items
                (uuid, kind, stored_name, display_name, thumb_name, mime,
                 size_bytes, width, height, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                item.uuid,
                item.kind,
                item.stored_name,
                item.display_name,
                item.thumb_name,
                item.mime,
                item.size_bytes,
                item.width,
                item.height,
                now_ts
            ],
        )
        .map_err(|e| e.to_string())?;
        added.push(ShelfItem {
            id: tx.last_insert_rowid(),
            uuid: item.uuid.to_string(),
            kind: item.kind.to_string(),
            stored_name: item.stored_name.to_string(),
            display_name: item.display_name.to_string(),
            thumb_name: item.thumb_name.map(ToString::to_string),
            mime: item.mime.map(ToString::to_string),
            size_bytes: item.size_bytes,
            width: item.width,
            height: item.height,
            created_at: now_ts,
        });
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(added)
}

pub fn list_shelf_items_db(conn: &Connection) -> Result<Vec<ShelfItem>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, uuid, kind, stored_name, display_name, thumb_name, mime,
                    size_bytes, width, height, created_at
             FROM shelf_items
             ORDER BY created_at DESC, id DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], row_to_shelf_item)
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn shelf_item_by_uuid_db(conn: &Connection, uuid: &str) -> Result<Option<ShelfItem>, String> {
    conn.query_row(
        "SELECT id, uuid, kind, stored_name, display_name, thumb_name, mime,
                size_bytes, width, height, created_at
         FROM shelf_items WHERE uuid = ?1",
        params![uuid],
        row_to_shelf_item,
    )
    .optional()
    .map_err(|e| e.to_string())
}

pub fn remove_shelf_item_db(conn: &Connection, uuid: &str) -> Result<(), String> {
    let changed = conn
        .execute("DELETE FROM shelf_items WHERE uuid = ?1", params![uuid])
        .map_err(|e| e.to_string())?;
    if changed == 0 {
        return Err("Shelf item not found".to_string());
    }
    Ok(())
}

pub fn clear_shelf_items_db(conn: &Connection) -> Result<(), String> {
    conn.execute("DELETE FROM shelf_items", [])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn shelf_stats_db(conn: &Connection) -> Result<ShelfStats, String> {
    conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM shelf_items",
        [],
        |row| {
            Ok(ShelfStats {
                count: row.get(0)?,
                total_bytes: row.get(1)?,
            })
        },
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> (Connection, i64) {
        let mut conn = Connection::open_in_memory().unwrap();
        let now = 1_700_000_000;
        init_schema(&mut conn, now).unwrap();
        (conn, now)
    }

    fn outbox_count(conn: &Connection) -> i64 {
        conn.query_row("SELECT COUNT(*) FROM sync_outbox", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn notes_write_outbox_and_soft_delete() {
        let (mut conn, now) = fresh();
        assert_eq!(outbox_count(&conn), 0);

        let note = add_note_item_db(&mut conn, "hello", now).unwrap();
        assert_eq!(note.content, "hello");
        assert!(!note.uuid.is_empty());
        assert_eq!(note.origin_device, ensure_device_id(&conn).unwrap());
        assert_eq!(list_notes_db(&conn).unwrap().len(), 1);
        assert_eq!(outbox_count(&conn), 1);

        let updated = update_note_item_db(&mut conn, note.id, "edited", now + 1).unwrap();
        assert_eq!(updated.content, "edited");
        assert_eq!(outbox_count(&conn), 2);

        delete_note_item_db(&mut conn, note.id, now + 2).unwrap();
        assert!(list_notes_db(&conn).unwrap().is_empty());
        assert_eq!(outbox_count(&conn), 3);

        let (deleted_at, uuid): (Option<i64>, String) = conn
            .query_row(
                "SELECT deleted_at, uuid FROM note_items WHERE id = ?1",
                params![note.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(deleted_at, Some(now + 2));
        assert_eq!(uuid, note.uuid);

        let outbox = list_pending_outbox_db(&conn).unwrap();
        assert_eq!(outbox.len(), 3);
        assert_eq!(outbox[0].kind, "upsert");
        assert_eq!(outbox[2].kind, "delete");
        assert!(serde_json::from_str::<serde_json::Value>(&outbox[0].payload_json).is_ok());
    }

    #[test]
    fn note_mutations_are_rejected_when_missing() {
        let (mut conn, now) = fresh();
        assert!(update_note_item_db(&mut conn, 999, "x", now).is_err());
        assert!(delete_note_item_db(&mut conn, 999, now).is_err());
        assert!(add_note_item_db(&mut conn, "   ", now).is_err());
    }

    #[test]
    fn reminders_derive_due_without_persisting_due_status() {
        let (mut conn, now) = fresh();
        let reminder = add_reminder_db(&mut conn, "1m test", now).unwrap();
        assert_eq!(reminder.status, "active");
        assert_eq!(list_reminders_db(&conn, now).unwrap().len(), 1);

        let due = list_reminders_db(&conn, now + 60).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].status, "due");

        let collected = collect_due_reminders_db(&conn, now + 60).unwrap();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].status, "due");
        assert!(collect_due_reminders_db(&conn, now + 60)
            .unwrap()
            .is_empty());

        let stored: String = conn
            .query_row(
                "SELECT status FROM reminders WHERE id = ?1",
                params![reminder.id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, "active");

        snooze_reminder_db(&mut conn, reminder.id, 10, now + 60).unwrap();
        assert_eq!(
            list_reminders_db(&conn, now + 60).unwrap()[0].status,
            "active"
        );
        dismiss_reminder_db(&mut conn, reminder.id, now + 120).unwrap();
        assert!(list_reminders_db(&conn, now + 120).unwrap().is_empty());
        assert_eq!(outbox_count(&conn), 3);

        restore_reminder_db(&mut conn, reminder.id, now + 180).unwrap();
        let restored = list_reminders_db(&conn, now + 180).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].status, "active");
        assert_eq!(
            list_reminders_db(&conn, now + 700).unwrap()[0].status,
            "due"
        );
        assert_eq!(outbox_count(&conn), 4);
    }

    #[test]
    fn legacy_single_note_migrates_once() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY CHECK (id = 1), content TEXT NOT NULL, updated_at INTEGER NOT NULL);
             INSERT INTO notes (id, content, updated_at) VALUES (1, '- alpha\n- beta', 1700000000);
             CREATE TABLE note_items (id INTEGER PRIMARY KEY AUTOINCREMENT, content TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
             CREATE TABLE reminders (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, due_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL);",
        )
        .unwrap();

        let now = 1_700_000_100;
        init_schema(&mut conn, now).unwrap();
        assert_eq!(list_notes_db(&conn).unwrap().len(), 2);

        conn.execute("UPDATE notes SET content = ''", []).unwrap();
        init_schema(&mut conn, now + 10).unwrap();
        assert_eq!(list_notes_db(&conn).unwrap().len(), 2);
    }

    #[test]
    fn migrates_old_note_and_reminder_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY CHECK (id = 1), content TEXT NOT NULL, updated_at INTEGER NOT NULL);
             INSERT INTO notes (id, content, updated_at) VALUES (1, '', 0);
             CREATE TABLE note_items (id INTEGER PRIMARY KEY AUTOINCREMENT, content TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
             INSERT INTO note_items (content, created_at, updated_at) VALUES ('old note', 1700000000, 1700000005);
             CREATE TABLE reminders (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, due_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL);
             INSERT INTO reminders (title, due_at, status, created_at) VALUES ('old due', 1700000010, 'due', 1700000000);",
        )
        .unwrap();

        let now = 1_700_000_100;
        init_schema(&mut conn, now).unwrap();

        let notes = list_notes_db(&conn).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].content, "old note");
        assert!(!notes[0].uuid.is_empty());
        assert!(notes[0].hlc.wall_ms >= 1_700_000_005_000);

        let reminder: (String, Option<i64>) = conn
            .query_row(
                "SELECT status, notified_at FROM reminders WHERE title = 'old due'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(reminder.0, "active");
        assert_eq!(reminder.1, Some(now));
        assert!(collect_due_reminders_db(&conn, now).unwrap().is_empty());

        // The first space upload should already have the migrated entities queued.
        assert!(outbox_count(&conn) >= 2);
    }

    #[test]
    fn device_id_is_stable_and_hlc_is_monotonic() {
        let (mut conn, now) = fresh();
        let device = ensure_device_id(&conn).unwrap();
        assert_eq!(device, ensure_device_id(&conn).unwrap());

        let first = add_note_item_db(&mut conn, "a", now).unwrap();
        let second = add_note_item_db(&mut conn, "b", now).unwrap();
        assert!(second.hlc > first.hlc);
        assert_eq!(first.hlc.device_id, device);
    }

    #[test]
    fn preferences_roundtrip_and_enqueue() {
        let (mut conn, now) = fresh();
        set_preference_db(&mut conn, "theme", "instrument", now).unwrap();
        assert_eq!(
            get_preference_db(&conn, "theme").unwrap().as_deref(),
            Some("instrument")
        );
        let outbox = list_pending_outbox_db(&conn).unwrap();
        assert_eq!(outbox.len(), 1);
        assert_eq!(outbox[0].entity_type, "preference");
        assert_eq!(outbox[0].entity_id, "theme");
    }

    #[test]
    fn applies_remote_note_lww_and_tombstone() {
        let (mut conn, now) = fresh();
        let local = add_note_item_db(&mut conn, "local", now).unwrap();

        let newer = Hlc::new(local.hlc.wall_ms + 1000, 0, "dev_remote");
        let payload = RemoteNotePayload {
            content: "remote".into(),
            created_at: now,
            updated_at: now + 1,
            deleted: false,
        };
        assert!(
            apply_remote_note_db(&mut conn, &local.uuid, &payload, &newer, "dev_remote").unwrap()
        );
        assert_eq!(list_notes_db(&conn).unwrap()[0].content, "remote");

        let older = Hlc::new(local.hlc.wall_ms - 1000, 0, "dev_remote");
        assert!(
            !apply_remote_note_db(&mut conn, &local.uuid, &payload, &older, "dev_remote").unwrap()
        );
        assert_eq!(list_notes_db(&conn).unwrap()[0].content, "remote");

        let delete = Hlc::new(newer.wall_ms + 1000, 0, "dev_remote");
        let tombstone = RemoteNotePayload {
            deleted: true,
            ..payload
        };
        assert!(
            apply_remote_note_db(&mut conn, &local.uuid, &tombstone, &delete, "dev_remote")
                .unwrap()
        );
        assert!(list_notes_db(&conn).unwrap().is_empty());
        let deleted_at: Option<i64> = conn
            .query_row(
                "SELECT deleted_at FROM note_items WHERE uuid = ?1",
                params![local.uuid],
                |row| row.get(0),
            )
            .unwrap();
        assert!(deleted_at.is_some());
    }

    #[test]
    fn applies_remote_reminder_and_preference() {
        let (mut conn, now) = fresh();
        let local = add_reminder_db(&mut conn, "1m local", now).unwrap();
        let newer = Hlc::new(local.hlc.wall_ms + 1000, 0, "dev_remote");
        let payload = RemoteReminderPayload {
            title: "remote reminder".into(),
            due_at: now + 300,
            status: "active".into(),
            created_at: now,
            deleted: false,
        };
        assert!(
            apply_remote_reminder_db(&mut conn, &local.uuid, &payload, &newer, "dev_remote")
                .unwrap()
        );
        let reminders = list_reminders_db(&conn, now).unwrap();
        assert_eq!(reminders.len(), 1);
        assert_eq!(reminders[0].title, "remote reminder");
        assert_eq!(reminders[0].due_at, now + 300);

        let preference = RemotePreferencePayload {
            key: "theme".into(),
            value: "instrument".into(),
        };
        assert!(
            apply_remote_preference_db(&mut conn, &preference, &newer, "dev_remote", now).unwrap()
        );
        assert_eq!(
            get_preference_db(&conn, "theme").unwrap().as_deref(),
            Some("instrument")
        );
        assert!(!apply_remote_preference_db(
            &mut conn,
            &preference,
            &Hlc::new(newer.wall_ms - 1, 0, "dev_remote"),
            "dev_remote",
            now
        )
        .unwrap());
    }

    #[test]
    fn file_backed_migration_and_reopen_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("kurobar-store-test-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notch.db");

        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE notes (id INTEGER PRIMARY KEY CHECK (id = 1), content TEXT NOT NULL, updated_at INTEGER NOT NULL);
                 INSERT INTO notes (id, content, updated_at) VALUES (1, '', 0);
                 CREATE TABLE note_items (id INTEGER PRIMARY KEY AUTOINCREMENT, content TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
                 INSERT INTO note_items (content, created_at, updated_at) VALUES ('file note', 1700000000, 1700000001);
                 CREATE TABLE reminders (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, due_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL);",
            )
            .unwrap();
        }

        let conn = init_connection(&path).unwrap();
        assert_eq!(list_notes_db(&conn).unwrap().len(), 1);
        assert_eq!(list_pending_outbox_db(&conn).unwrap().len(), 1);
        drop(conn);

        let conn = init_connection(&path).unwrap();
        assert_eq!(list_notes_db(&conn).unwrap().len(), 1);
        assert_eq!(list_pending_outbox_db(&conn).unwrap().len(), 1);
        drop(conn);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn outbox_sent_and_acked_markers() {
        let (mut conn, now) = fresh();
        add_note_item_db(&mut conn, "a", now).unwrap();
        let op = list_pending_outbox_db(&conn).unwrap().remove(0);
        mark_outbox_sent_db(&conn, &op.op_id, now + 1).unwrap();
        assert!(list_pending_outbox_db(&conn).unwrap().is_empty());
        mark_outbox_acked_db(&conn, &op.op_id, 7).unwrap();
        let seq: Option<i64> = conn
            .query_row(
                "SELECT acked_seq FROM sync_outbox WHERE op_id = ?1",
                params![op.op_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(seq, Some(7));
    }

    #[test]
    fn shelf_items_round_trip_in_newest_first_order() {
        let (mut conn, now) = fresh();
        let first = NewShelfItem {
            uuid: "a",
            kind: "screenshot",
            stored_name: "a.png",
            display_name: "shot-a.png",
            thumb_name: Some("a.thumb.png"),
            mime: Some("image/png"),
            size_bytes: 10,
            width: Some(4),
            height: Some(3),
        };
        let second = NewShelfItem {
            uuid: "b",
            kind: "file",
            stored_name: "b.pdf",
            display_name: "report.pdf",
            thumb_name: None,
            mime: Some("application/pdf"),
            size_bytes: 20,
            width: None,
            height: None,
        };
        add_shelf_items_db(&mut conn, &[first, second], now).unwrap();

        let listed = list_shelf_items_db(&conn).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].uuid, "b");
        assert_eq!(listed[1].uuid, "a");
        assert_eq!(
            shelf_stats_db(&conn).unwrap(),
            ShelfStats {
                count: 2,
                total_bytes: 30
            }
        );
    }

    #[test]
    fn shelf_remove_and_clear_cover_all_rows() {
        let (conn, now) = fresh();
        add_shelf_item_db(
            &conn,
            &NewShelfItem {
                uuid: "a",
                kind: "file",
                stored_name: "a.bin",
                display_name: "a.bin",
                thumb_name: None,
                mime: None,
                size_bytes: 1,
                width: None,
                height: None,
            },
            now,
        )
        .unwrap();
        remove_shelf_item_db(&conn, "a").unwrap();
        assert!(list_shelf_items_db(&conn).unwrap().is_empty());
        assert!(remove_shelf_item_db(&conn, "missing").is_err());

        add_shelf_item_db(
            &conn,
            &NewShelfItem {
                uuid: "b",
                kind: "file",
                stored_name: "b.bin",
                display_name: "b.bin",
                thumb_name: None,
                mime: None,
                size_bytes: 2,
                width: None,
                height: None,
            },
            now + 1,
        )
        .unwrap();
        clear_shelf_items_db(&conn).unwrap();
        assert!(list_shelf_items_db(&conn).unwrap().is_empty());
    }

    #[test]
    fn shelf_batch_is_atomic_and_rejects_unknown_kind() {
        let (mut conn, now) = fresh();
        let ok = NewShelfItem {
            uuid: "a",
            kind: "file",
            stored_name: "a.bin",
            display_name: "a.bin",
            thumb_name: None,
            mime: None,
            size_bytes: 1,
            width: None,
            height: None,
        };
        let bad = NewShelfItem {
            uuid: "a",
            kind: "file",
            stored_name: "b.bin",
            display_name: "b.bin",
            thumb_name: None,
            mime: None,
            size_bytes: 1,
            width: None,
            height: None,
        };
        assert!(add_shelf_items_db(&mut conn, &[ok, bad], now).is_err());
        assert!(list_shelf_items_db(&conn).unwrap().is_empty());

        let unknown = NewShelfItem {
            uuid: "c",
            kind: "other",
            stored_name: "c.bin",
            display_name: "c.bin",
            thumb_name: None,
            mime: None,
            size_bytes: 1,
            width: None,
            height: None,
        };
        assert!(add_shelf_item_db(&conn, &unknown, now).is_err());
    }
}
