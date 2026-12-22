package cli

import (
	"context"
	"fmt"
	"os/signal"
	"syscall"

	"github.com/godbus/dbus/v5"
	"github.com/spf13/cobra"

	sksdbus "github.com/debdutdeb/sks/internal/dbus"
	"github.com/debdutdeb/sks/internal/store/sqlitevault"
)

func newServeCmd(app *appContext) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Unlock the keyring vault and serve org.freedesktop.secrets on the session bus",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pass, err := ReadPassphrase("Keyring passphrase: ", app.passFD, "SKS_PASSPHRASE", false)
			if err != nil {
				return err
			}
			defer pass.Destroy()

			vault, err := sqlitevault.Open(app.cfg.Store.SQLite.Path, pass, true)
			if err != nil {
				return fmt.Errorf("open vault: %w", err)
			}
			defer vault.Close()
			app.logger.Info("vault opened", "path", app.cfg.Store.SQLite.Path)

			conn, err := dbus.ConnectSessionBus()
			if err != nil {
				return fmt.Errorf("connect session bus: %w", err)
			}
			defer conn.Close()

			srv, err := sksdbus.NewServer(conn, vault, app.logger)
			if err != nil {
				return fmt.Errorf("start secret service: %w", err)
			}
			defer srv.Close()

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			<-ctx.Done()
			app.logger.Info("shutting down sks")
			return nil
		},
	}
}
