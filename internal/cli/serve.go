package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/spf13/cobra"

	"github.com/debdutdeb/sks/internal/control"
	sksdbus "github.com/debdutdeb/sks/internal/dbus"
	"github.com/debdutdeb/sks/internal/logind"
	"github.com/debdutdeb/sks/internal/prompt"
	"github.com/debdutdeb/sks/internal/secret"
	"github.com/debdutdeb/sks/internal/store"
	"github.com/debdutdeb/sks/internal/store/sqlitevault"
	"github.com/debdutdeb/sks/internal/store/vaultmgr"
)

type daemonControlHandler struct {
	mgr *vaultmgr.Manager
}

func (h *daemonControlHandler) Status() bool {
	return h.mgr.IsLocked()
}

func (h *daemonControlHandler) Lock() error {
	return h.mgr.Lock()
}

func (h *daemonControlHandler) Unlock(pass *secret.Bytes, ifExists bool) (bool, error) {
	if ifExists && !h.mgr.Exists() {
		return true, nil
	}
	if err := h.mgr.Unlock(pass, !ifExists); err != nil {
		return false, err
	}
	return false, nil
}

func (h *daemonControlHandler) Rekey(ctx context.Context, oldPass, newPass *secret.Bytes) error {
	return h.mgr.Rekey(ctx, oldPass, newPass)
}

func (h *daemonControlHandler) SetEnv(env map[string]string) {
	allowed := map[string]bool{
		"DISPLAY":         true,
		"XAUTHORITY":      true,
		"WAYLAND_DISPLAY": true,
	}
	for k, v := range env {
		if allowed[k] && v != "" {
			_ = os.Setenv(k, v)
		}
	}
}

func openSQLiteVault(path string, pass *secret.Bytes, createIfMissing bool) (store.Store, error) {
	return sqlitevault.Open(path, pass, createIfMissing)
}

func newServeCmd(app *appContext) *cobra.Command {
	var startLocked bool
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve org.freedesktop.secrets on the session bus",
		RunE: func(_ *cobra.Command, _ []string) error {
			autoLock, err := app.cfg.Security.ParsedAutoLockTimeout()
			if err != nil {
				return err
			}

			prompter, err := prompt.New(app.cfg.Prompt)
			if err != nil {
				return fmt.Errorf("configure prompter: %w", err)
			}

			mgr := vaultmgr.New(app.cfg.Store.SQLite.Path, openSQLiteVault)
			defer mgr.Close()

			if !startLocked {
				pass, err := ReadPassphrase("Keyring passphrase: ", app.passFD, "SKS_PASSPHRASE", false)
				if err != nil {
					return err
				}
				err = mgr.Unlock(pass, true)
				pass.Destroy()
				if err != nil {
					return fmt.Errorf("open vault: %w", err)
				}
				app.logger.Info("vault opened", "path", app.cfg.Store.SQLite.Path)
			} else {
				app.logger.Info("starting sks in locked mode", "path", app.cfg.Store.SQLite.Path)
			}

			conn, err := dbus.ConnectSessionBus()
			if err != nil {
				return fmt.Errorf("connect session bus: %w", err)
			}
			defer conn.Close()

			srv, err := sksdbus.NewServer(conn, mgr, prompter, app.cfg.Prompt, app.logger)
			if err != nil {
				return fmt.Errorf("start secret service: %w", err)
			}
			defer srv.Close()

			ctrlSrv, err := control.Listen(app.cfg.Runtime.SocketPath, &daemonControlHandler{mgr: mgr}, app.logger)
			if err != nil {
				return fmt.Errorf("start control socket: %w", err)
			}
			defer ctrlSrv.Close()

			stopLogind := logind.Start(
				app.cfg.Security.LockOnSleep,
				app.cfg.Security.LockOnSessionLock,
				func() {
					if err := mgr.Lock(); err != nil {
						app.logger.Warn("logind lock failed", "error", err)
					}
				},
				app.logger,
			)
			defer stopLogind()

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			if autoLock > 0 {
				interval := autoLock / 4
				if interval > 15*time.Second {
					interval = 15 * time.Second
				}
				if interval < 100*time.Millisecond {
					interval = 100 * time.Millisecond
				}
				go func() {
					ticker := time.NewTicker(interval)
					defer ticker.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-ticker.C:
							if !mgr.IsLocked() && time.Since(mgr.LastActivity()) >= autoLock {
								app.logger.Info("auto-locking vault after idle timeout", "timeout", autoLock)
								_ = mgr.Lock()
							}
						}
					}
				}()
			}

			<-ctx.Done()
			app.logger.Info("shutting down sks")
			return nil
		},
	}
	cmd.Flags().BoolVar(&startLocked, "locked", false, "start locked and prompt on demand via org.freedesktop.Secret.Prompt")
	return cmd
}
