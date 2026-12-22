package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/adrg/xdg"
	"github.com/spf13/viper"
)

// Config holds application configuration loaded from defaults, config file, env vars, and flags.
type Config struct {
	Store   StoreConfig   `mapstructure:"store"`
	Logging LoggingConfig `mapstructure:"logging"`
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
	}
}

// SetDefaults registers default configuration values on v.
func SetDefaults(v *viper.Viper) {
	def := DefaultConfig()
	v.SetDefault("store.backend", def.Store.Backend)
	v.SetDefault("store.sqlite.path", def.Store.SQLite.Path)
	v.SetDefault("logging.level", def.Logging.Level)
	v.SetDefault("logging.file", def.Logging.File)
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
	return &cfg, nil
}
