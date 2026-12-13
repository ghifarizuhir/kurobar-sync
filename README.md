# kurobar-sync

Shared Rust data and protocol layer for KuroBar desktop and Android.

- `crates/protocol` — wire types, HLC, Ed25519/X25519/XChaCha20 crypto.
- `crates/store` — SQLite schema, migrations, CRUD, reminder parser, outbox.
- `crates/client` — relay HTTP client, sync engine (outbox pump + HLC apply),
  pairing/join session, epoch key rotation, encrypted presence/remote-command
  payloads, and the `ConfigProtector` hook used by the OS keyring/Android
  Keystore to seal `sync.json`.

Consumers:

- `kurobar-relay` uses `kurobar-protocol`.
- `kurobar-core` uses `kurobar-protocol` + `kurobar-store` + `kurobar-client`.
- `kurobar-mobile` uses all three.

During development consumers use relative path dependencies. Pin a tag before
publishing standalone binaries.

## Verify

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
