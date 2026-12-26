# sks

Simple Keyring Service for an `i3` setup, written in Go (with an optional companion C PAM module for login-manager auto-unlock).

- **Single static binary** (`CGO_ENABLED=0`, zero C/runtime dependencies).
- **Pluggable storage interface** ([`internal/store/store.go`](internal/store/store.go)) with real locking ([`internal/store/vaultmgr/manager.go`](internal/store/vaultmgr/manager.go)), defaulting to a pure-Go whole-database encrypted SQLite vault (`modernc.org/sqlite` + `Argon2id` + `AES-256-GCM`) that persists atomically on every mutation. A CGO SQLCipher backend can be added later against the same interface.
- **FreeDesktop Secret Service API** over D-Bus (`org.freedesktop.secrets` at `/org/freedesktop/secrets`), supporting `Service`, `Collection`, `Item`, `Session`, `Prompt`, `default`/`login` aliases, both `plain` and `dh-ietf1024-sha256-aes128-cbc-pkcs7` session encryption, and automatic `NameOwnerChanged` session cleanup.
- **Locked startup & GUI unlock prompts**: supports `rofi -dmenu -password` (`exec` mode) and `pinentry` (`github.com/twpayne/go-pinentry/v4`), retry handling, and concurrent prompt deduplication.
- **Runtime control & auto-lock**: `$XDG_RUNTIME_DIR/sks.sock` (`0600` + `SO_PEERCRED`), `sks lock`/`unlock`/`status`, idle timeout, and `systemd-logind` (`PrepareForSleep` / `Session.Lock`) listeners.
- **Companion PAM module** (`pam/pam_sks.c`): unlocks on login (`pam_sm_open_session`) and syncs password changes (`pam_sm_chauthtok`).

## Build & Install

```sh
make all              # builds bin/sks (CGO_ENABLED=0) and bin/pam_sks.so
make test             # runs go test -v -race ./...
sudo make install     # installs /usr/local/bin/sks
sudo make install-pam # installs /usr/lib/security/pam_sks.so
make install-user     # installs systemd --user unit & D-Bus activation file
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

# Start locked (recommended for systemd --user / D-Bus activation)
sks serve --locked

# Start unlocked directly
sks serve

# Runtime control over $XDG_RUNTIME_DIR/sks.sock
sks status
sks lock
sks unlock [--start] [--if-exists]

# Rotate the vault passphrase (rekeys running daemon in place if active)
sks store passwd [--if-exists]

# Replace an existing vault with a fresh empty vault
sks store recreate --force
```

## Configuration & XDG Paths

Configured via defaults, TOML config file, `SKS_*` environment variables, and CLI flags:

- Config: `$XDG_CONFIG_HOME/sks/config.toml` (override with `--config`)
- Vault DB: `$XDG_DATA_HOME/sks/sks.db` (override with `--db-path` or `SKS_STORE_SQLITE_PATH`)
- Log file: `$XDG_STATE_HOME/sks/sks.log` (override with `--log-file` or `SKS_LOGGING_FILE`)
- Control socket: `$XDG_RUNTIME_DIR/sks.sock` (override with `--socket-path` or `SKS_RUNTIME_SOCKET_PATH`)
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

[prompt]
mode = "exec" # or "pinentry"
command = ["rofi", "-dmenu", "-password", "-p", "Unlock sks"]
# pinentry_binary = "pinentry-gtk-2"
max_attempts = 3
prompt_on_search = true

[security]
auto_lock_timeout = "0s" # e.g. "15m" to enable idle auto-lock
lock_on_sleep = true
lock_on_session_lock = true

[runtime]
socket_path = "/run/user/1000/sks.sock"
```

## Login Manager & `i3` Integration

See [`contrib/pam/README.md`](contrib/pam/README.md) for `/etc/pam.d/*` setup and [`contrib/i3/config.snippet`](contrib/i3/config.snippet) for `i3`, `xss-lock`, environment propagation, and masking `gnome-keyring`.

## Testing

```sh
go test -v -race ./...
```

The repository also includes `.envrc` and `scripts/` helpers for testing against an isolated session D-Bus instance using `busctl` or `secret-tool`.
