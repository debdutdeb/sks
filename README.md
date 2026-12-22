# sks

Simple Keyring Service for an `i3` setup, written in Go.

- **Single static binary** (`CGO_ENABLED=0`, zero C/runtime dependencies).
- **Pluggable storage interface** ([`internal/store/store.go`](internal/store/store.go)), defaulting to a pure-Go whole-database encrypted SQLite vault (`modernc.org/sqlite` + `Argon2id` + `AES-256-GCM`) that persists atomically on every mutation. A CGO SQLCipher backend can be added later against the same interface.
- **FreeDesktop Secret Service API** over D-Bus (`org.freedesktop.secrets` at `/org/freedesktop/secrets`), supporting `Service`, `Collection`, `Item`, `Session`, `Prompt`, aliases (including `default`), and both `plain` and `dh-ietf1024-sha256-aes128-cbc-pkcs7` session encryption.

## Build

```sh
CGO_ENABLED=0 go build -o ./bin/sks ./cmd/sks
```

## Usage

Passphrases are read (in priority order) from:
1. `--passphrase-fd <fd>` (and `--new-passphrase-fd <fd>` for `store passwd`)
2. `SKS_PASSPHRASE` (and `SKS_NEW_PASSPHRASE` for `store passwd`)
3. Piped `stdin`
4. Interactive hidden terminal prompt

```sh
# Initialize a new encrypted vault
sks store init

# Start the D-Bus Secret Service daemon
sks serve

# Rotate the vault passphrase
sks store passwd

# Replace an existing vault with a fresh empty vault
sks store recreate --force
```

## Configuration & XDG Paths

Configured via defaults, TOML config file, `SKS_*` environment variables, and CLI flags:

- Config: `$XDG_CONFIG_HOME/sks/config.toml` (override with `--config`)
- Vault DB: `$XDG_DATA_HOME/sks/sks.db` (override with `--db-path` or `SKS_STORE_SQLITE_PATH`)
- Log file: `$XDG_STATE_HOME/sks/sks.log` (override with `--log-file` or `SKS_LOGGING_FILE`)
- Log level: `info` (override with `-l`/`--log-level` or `SKS_LOGGING_LEVEL`)

Example `config.toml`:

```toml
[store]
backend = "sqlite"

[store.sqlite]
path = "/home/user/.local/share/sks/sks.db"

[logging]
level = "info"
file = "/home/user/.local/state/sks/sks.log"
```

## Testing

```sh
go test -v -race ./...
```

The repository also includes `.envrc` and `scripts/` helpers for testing against an isolated session D-Bus instance using `busctl` or `secret-tool`.
