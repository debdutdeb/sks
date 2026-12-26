package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/debdutdeb/sks/internal/control"
)

func newStatusCmd(app *appContext) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Report whether the running sks daemon is locked or unlocked",
		RunE: func(_ *cobra.Command, _ []string) error {
			locked, err := control.Status(app.cfg.Runtime.SocketPath)
			if err != nil {
				if control.IsNotRunning(err) {
					fmt.Fprintln(os.Stdout, "stopped")
					return err
				}
				return err
			}
			if locked {
				fmt.Fprintln(os.Stdout, "locked")
			} else {
				fmt.Fprintln(os.Stdout, "unlocked")
			}
			return nil
		},
	}
}

func newLockCmd(app *appContext) *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Lock the running sks daemon and clear keys from memory",
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := control.Lock(app.cfg.Runtime.SocketPath); err != nil {
				return fmt.Errorf("lock daemon: %w", err)
			}
			app.logger.Info("vault locked")
			return nil
		},
	}
}

func newUnlockCmd(app *appContext) *cobra.Command {
	var (
		autoStart bool
		ifExists  bool
	)
	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the running sks daemon (optionally starting it if stopped)",
		RunE: func(_ *cobra.Command, _ []string) error {
			if ifExists {
				if _, err := os.Stat(app.cfg.Store.SQLite.Path); errors.Is(err, os.ErrNotExist) {
					app.logger.Debug("vault does not exist; skipping unlock", "path", app.cfg.Store.SQLite.Path)
					return nil
				}
			}

			pass, err := ReadPassphrase("Keyring passphrase: ", app.passFD, "SKS_PASSPHRASE", false)
			if err != nil {
				return err
			}
			defer pass.Destroy()

			skipped, err := control.Unlock(app.cfg.Runtime.SocketPath, pass, ifExists)
			if err == nil {
				if skipped {
					app.logger.Debug("unlock skipped by daemon")
				} else {
					app.logger.Info("vault unlocked")
				}
				return nil
			}
			if !control.IsNotRunning(err) || !autoStart {
				return fmt.Errorf("unlock daemon: %w", err)
			}

			exe, err := os.Executable()
			if err != nil {
				return fmt.Errorf("resolve executable: %w", err)
			}

			r, w, err := os.Pipe()
			if err != nil {
				return fmt.Errorf("create passphrase pipe: %w", err)
			}

			args := []string{
				"serve",
				"--db-path", app.cfg.Store.SQLite.Path,
				"--log-file", app.cfg.Logging.File,
				"--log-level", app.cfg.Logging.Level,
				"--socket-path", app.cfg.Runtime.SocketPath,
				"--passphrase-fd", "3",
			}
			if app.cfgFile != "" {
				args = append([]string{"--config", app.cfgFile}, args...)
			}

			proc := exec.Command(exe, args...)
			proc.ExtraFiles = []*os.File{r}
			proc.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
			if err == nil {
				proc.Stdin = devNull
				proc.Stdout = devNull
				proc.Stderr = devNull
			}
			if err := proc.Start(); err != nil {
				_ = r.Close()
				_ = w.Close()
				if devNull != nil {
					_ = devNull.Close()
				}
				return fmt.Errorf("start sks serve: %w", err)
			}
			_ = r.Close()
			if devNull != nil {
				_ = devNull.Close()
			}
			_ = proc.Process.Release()

			buf := append(pass.Clone().Bytes(), '\n')
			_, werr := w.Write(buf)
			clear(buf)
			_ = w.Close()
			if werr != nil {
				return fmt.Errorf("send passphrase to daemon: %w", werr)
			}

			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				locked, serr := control.Status(app.cfg.Runtime.SocketPath)
				if serr == nil && !locked {
					app.logger.Info("started and unlocked sks daemon")
					return nil
				}
				time.Sleep(100 * time.Millisecond)
			}
			return errors.New("started sks daemon but timed out waiting for unlock")
		},
	}
	cmd.Flags().BoolVar(&autoStart, "start", false, "start sks serve in the background if not already running")
	cmd.Flags().BoolVar(&ifExists, "if-exists", false, "exit successfully without creating a vault if none exists")
	return cmd
}
