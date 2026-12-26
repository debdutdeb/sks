package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/adrg/xdg"
	"github.com/spf13/viper"
)

// Config holds application configuration loaded from defaults, config file, env vars, and flags.
type Config struct {
	Store    StoreConfig    `mapstructure:"store"`
	Logging  LoggingConfig  `mapstructure:"logging"`
	Prompt   PromptConfig   `mapstructure:"prompt"`
	Security SecurityConfig `mapstructure:"security"`
	Runtime  RuntimeConfig  `mapstructure:"runtime"`
}

// StoreConfig selects and configures the keyring storage backend.
type StoreConfig struct {
	Backend string       `mapstructure:"backend"`
	SQLite  SQLiteConfig `mapstructure:"sqlite"`
}

// SQLiteConfig holds configuration for the encrypted SQLite backend.
type SQLiteConfig struct {
	Path string `mapstructure:"path"`
}

// LoggingConfig configures structured logging output.
type LoggingConfig struct {
	Level string `mapstructure:"level"`
	File  string `mapstructure:"file"`
}

// PromptConfig configures the GUI unlock prompt invoked when locked clients call Unlock or SearchItems.
type PromptConfig struct {
	Mode           string   `mapstructure:"mode"`             // "exec" (default) or "pinentry"
	Command        []string `mapstructure:"command"`          // default ["rofi", "-dmenu", "-password", "-p", "Unlock sks"]
	PinentryBinary string   `mapstructure:"pinentry_binary"`  // optional pinentry binary override
	MaxAttempts    int      `mapstructure:"max_attempts"`     // default 3
	PromptOnSearch bool     `mapstructure:"prompt_on_search"` // default true
}

// SecurityConfig configures automatic vault locking triggers.
type SecurityConfig struct {
	AutoLockTimeout   string `mapstructure:"auto_lock_timeout"`    // Go duration string, default "0s"
	LockOnSleep       bool   `mapstructure:"lock_on_sleep"`        // default true
	LockOnSessionLock bool   `mapstructure:"lock_on_session_lock"` // default true
}

// ParsedAutoLockTimeout parses AutoLockTimeout into a time.Duration.
// Empty string, "0", and "0s" disable idle auto-lock and return 0.
func (s SecurityConfig) ParsedAutoLockTimeout() (time.Duration, error) {
	raw := strings.TrimSpace(s.AutoLockTimeout)
	if raw == "" || raw == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid security.auto_lock_timeout %q: %w", s.AutoLockTimeout, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("security.auto_lock_timeout must not be negative: %q", s.AutoLockTimeout)
	}
	return d, nil
}

// RuntimeConfig configures runtime IPC resources.
type RuntimeConfig struct {
	SocketPath string `mapstructure:"socket_path"`
}

// DefaultConfigFile returns the default configuration file path under XDG_CONFIG_HOME.
func DefaultConfigFile() string {
	return filepath.Join(xdg.ConfigHome, "sks", "config.toml")
}

// DefaultConfig returns the default configuration using standard XDG base directories.
func DefaultConfig() Config {
	return Config{
		Store: StoreConfig{
			Backend: "sqlite",
			SQLite: SQLiteConfig{
				Path: filepath.Join(xdg.DataHome, "sks", "sks.db"),
			},
		},
		Logging: LoggingConfig{
			Level: "info",
			File:  filepath.Join(xdg.StateHome, "sks", "sks.log"),
		},
		Prompt: PromptConfig{
			Mode:           "exec",
			Command:        []string{"rofi", "-dmenu", "-password", "-p", "Unlock sks"},
			PinentryBinary: "",
			MaxAttempts:    3,
			PromptOnSearch: true,
		},
		Security: SecurityConfig{
			AutoLockTimeout:   "0s",
			LockOnSleep:       true,
			LockOnSessionLock: true,
		},
		Runtime: RuntimeConfig{
			SocketPath: filepath.Join(xdg.RuntimeDir, "sks.sock"),
		},
	}
}

// SetDefaults registers default configuration values on v.
func SetDefaults(v *viper.Viper) {
	def := DefaultConfig()
	v.SetDefault("store.backend", def.Store.Backend)
	v.SetDefault("store.sqlite.path", def.Store.SQLite.Path)
	v.SetDefault("logging.level", def.Logging.Level)
	v.SetDefault("logging.file", def.Logging.File)
	v.SetDefault("prompt.mode", def.Prompt.Mode)
	v.SetDefault("prompt.command", def.Prompt.Command)
	v.SetDefault("prompt.pinentry_binary", def.Prompt.PinentryBinary)
	v.SetDefault("prompt.max_attempts", def.Prompt.MaxAttempts)
	v.SetDefault("prompt.prompt_on_search", def.Prompt.PromptOnSearch)
	v.SetDefault("security.auto_lock_timeout", def.Security.AutoLockTimeout)
	v.SetDefault("security.lock_on_sleep", def.Security.LockOnSleep)
	v.SetDefault("security.lock_on_session_lock", def.Security.LockOnSessionLock)
	v.SetDefault("runtime.socket_path", def.Runtime.SocketPath)
}

// Load populates Config from defaults, optional TOML config file, SKS_* env vars,
// and any flags already bound to v.
func Load(v *viper.Viper, cfgFile string) (*Config, error) {
	if v == nil {
		v = viper.New()
	}

	SetDefaults(v)
	v.SetEnvPrefix("SKS")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	v.AutomaticEnv()

	if cfgFile != "" {
		v.SetConfigFile(cfgFile)
	} else {
		v.SetConfigName("config")
		v.SetConfigType("toml")
		v.AddConfigPath(filepath.Join(xdg.ConfigHome, "sks"))
	}

	if err := v.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if cfgFile != "" || !errors.As(err, &notFound) {
			return nil, fmt.Errorf("read config: %w", err)
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}
	if cfg.Prompt.MaxAttempts <= 0 {
		cfg.Prompt.MaxAttempts = 3
	}
	return &cfg, nil
}
