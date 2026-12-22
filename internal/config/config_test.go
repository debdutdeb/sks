package config

import (
	"os"
	"path/filepath"
	"testing"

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
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("SKS_LOGGING_LEVEL", "debug")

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
}

func TestLoadExplicitMissingFileErrors(t *testing.T) {
	v := viper.New()
	if _, err := Load(v, filepath.Join(t.TempDir(), "does-not-exist.toml")); err == nil {
		t.Fatalf("expected error for missing explicit config file")
	}
}
