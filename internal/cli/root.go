package cli

import (
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/debdutdeb/sks/internal/config"
	"github.com/debdutdeb/sks/internal/logging"
)

type appContext struct {
	v          *viper.Viper
	cfg        *config.Config
	cfgFile    string
	passFD     int
	logger     *slog.Logger
	closeLogFn func() error
}

// NewRootCmd constructs the root Cobra command for sks.
func NewRootCmd() *cobra.Command {
	app := &appContext{
		v:          viper.New(),
		passFD:     -1,
		closeLogFn: func() error { return nil },
	}
	def := config.DefaultConfig()

	root := &cobra.Command{
		Use:          "sks",
		Short:        "Simple Keyring Service implementing org.freedesktop.secrets",
		SilenceUsage: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(app.v, app.cfgFile)
			if err != nil {
				return err
			}
			app.cfg = cfg

			logger, closeFn, err := logging.Init(cfg.Logging.File, cfg.Logging.Level)
			if err != nil {
				return err
			}
			app.logger = logger
			app.closeLogFn = closeFn
			app.logger.Debug("configuration loaded",
				"backend", cfg.Store.Backend,
				"db_path", cfg.Store.SQLite.Path,
				"socket_path", cfg.Runtime.SocketPath,
				"log_file", cfg.Logging.File,
				"log_level", cfg.Logging.Level,
			)
			return nil
		},
		PersistentPostRunE: func(_ *cobra.Command, _ []string) error {
			if app.closeLogFn != nil {
				return app.closeLogFn()
			}
			return nil
		},
	}

	pf := root.PersistentFlags()
	pf.StringVar(&app.cfgFile, "config", "", fmt.Sprintf("config file path (default %s)", config.DefaultConfigFile()))
	pf.StringP("log-level", "l", def.Logging.Level, "log level (debug, info, warn, error)")
	pf.String("log-file", def.Logging.File, "log file path")
	pf.String("db-path", def.Store.SQLite.Path, "encrypted vault database path")
	pf.String("socket-path", def.Runtime.SocketPath, "control Unix socket path")
	pf.IntVar(&app.passFD, "passphrase-fd", -1, "file descriptor to read the vault passphrase from")

	_ = app.v.BindPFlag("logging.level", pf.Lookup("log-level"))
	_ = app.v.BindPFlag("logging.file", pf.Lookup("log-file"))
	_ = app.v.BindPFlag("store.sqlite.path", pf.Lookup("db-path"))
	_ = app.v.BindPFlag("runtime.socket_path", pf.Lookup("socket-path"))

	root.AddCommand(newServeCmd(app))
	root.AddCommand(newStoreCmd(app))
	root.AddCommand(newLockCmd(app))
	root.AddCommand(newUnlockCmd(app))
	root.AddCommand(newStatusCmd(app))
	return root
}

// Execute runs the root sks CLI command.
func Execute() error {
	return NewRootCmd().Execute()
}
