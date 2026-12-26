package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/spf13/viper"
)

func TestLoadDefaults(t *testing.T) {
	v := viper.New()
	cfg, err := Load(v, "")
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}

	def := DefaultConfig()
	if cfg.Store.Backend != def.Store.Backend {
		t.Fatalf("expected backend %q, got %q", def.Store.Backend, cfg.Store.Backend)
	}
	if cfg.Store.SQLite.Path != def.Store.SQLite.Path {
		t.Fatalf("expected db path %q, got %q", def.Store.SQLite.Path, cfg.Store.SQLite.Path)
	}
	if cfg.Logging.Level != def.Logging.Level {
		t.Fatalf("expected log level %q, got %q", def.Logging.Level, cfg.Logging.Level)
	}
	if cfg.Logging.File != def.Logging.File {
		t.Fatalf("expected log file %q, got %q", def.Logging.File, cfg.Logging.File)
	}
	if cfg.Prompt.Mode != "exec" || !slices.Equal(cfg.Prompt.Command, def.Prompt.Command) {
		t.Fatalf("unexpected prompt defaults: %+v", cfg.Prompt)
	}
	if cfg.Prompt.MaxAttempts != 3 || !cfg.Prompt.PromptOnSearch {
		t.Fatalf("unexpected prompt flags: %+v", cfg.Prompt)
	}
	if !cfg.Security.LockOnSleep || !cfg.Security.LockOnSessionLock || cfg.Security.AutoLockTimeout != "0s" {
		t.Fatalf("unexpected security defaults: %+v", cfg.Security)
	}
	if d, err := cfg.Security.ParsedAutoLockTimeout(); err != nil || d != 0 {
		t.Fatalf("expected 0 auto-lock timeout, got %v err=%v", d, err)
	}
	if cfg.Runtime.SocketPath != def.Runtime.SocketPath {
		t.Fatalf("expected socket path %q, got %q", def.Runtime.SocketPath, cfg.Runtime.SocketPath)
	}
}

func TestLoadFileAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	content := `
[store]
backend = "sqlite"
[store.sqlite]
path = "/custom/sks.db"

[logging]
level = "warn"
file = "/custom/sks.log"

[prompt]
mode = "exec"
command = ["dmenu", "-P", "-p", "Pass:"]
pinentry_binary = "pinentry-curses"
max_attempts = 5
prompt_on_search = false

[security]
auto_lock_timeout = "15m"
lock_on_sleep = false
lock_on_session_lock = true

[runtime]
socket_path = "/custom/sks.sock"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("SKS_LOGGING_LEVEL", "debug")
	t.Setenv("SKS_PROMPT_MODE", "pinentry")
	t.Setenv("SKS_SECURITY_AUTO_LOCK_TIMEOUT", "5m")
	t.Setenv("SKS_RUNTIME_SOCKET_PATH", "/env/sks.sock")

	v := viper.New()
	cfg, err := Load(v, cfgPath)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}
	if cfg.Store.SQLite.Path != "/custom/sks.db" {
		t.Fatalf("expected /custom/sks.db, got %q", cfg.Store.SQLite.Path)
	}
	if cfg.Logging.File != "/custom/sks.log" {
		t.Fatalf("expected /custom/sks.log, got %q", cfg.Logging.File)
	}
	if cfg.Logging.Level != "debug" {
		t.Fatalf("expected env override debug, got %q", cfg.Logging.Level)
	}
	if cfg.Prompt.Mode != "pinentry" || cfg.Prompt.PinentryBinary != "pinentry-curses" || cfg.Prompt.MaxAttempts != 5 || cfg.Prompt.PromptOnSearch {
		t.Fatalf("unexpected prompt config: %+v", cfg.Prompt)
	}
	if !slices.Equal(cfg.Prompt.Command, []string{"dmenu", "-P", "-p", "Pass:"}) {
		t.Fatalf("unexpected prompt command: %v", cfg.Prompt.Command)
	}
	if d, err := cfg.Security.ParsedAutoLockTimeout(); err != nil || d != 5*time.Minute {
		t.Fatalf("expected 5m auto lock timeout, got %v err=%v", d, err)
	}
	if cfg.Security.LockOnSleep || !cfg.Security.LockOnSessionLock {
		t.Fatalf("unexpected security booleans: %+v", cfg.Security)
	}
	if cfg.Runtime.SocketPath != "/env/sks.sock" {
		t.Fatalf("expected /env/sks.sock, got %q", cfg.Runtime.SocketPath)
	}
}

func TestLoadExplicitMissingFileErrors(t *testing.T) {
	v := viper.New()
	if _, err := Load(v, filepath.Join(t.TempDir(), "does-not-exist.toml")); err == nil {
		t.Fatalf("expected error for missing explicit config file")
	}
}

func TestParsedAutoLockTimeoutErrors(t *testing.T) {
	for _, raw := range []string{"not-a-duration", "-1m"} {
		if _, err := (SecurityConfig{AutoLockTimeout: raw}).ParsedAutoLockTimeout(); err == nil {
			t.Fatalf("expected error for %q", raw)
		}
	}
}
