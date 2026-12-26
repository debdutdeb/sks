package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/debdutdeb/sks/internal/control"
	"github.com/debdutdeb/sks/internal/store/sqlitevault"
)

func newStoreCmd(app *appContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "store",
		Short: "Manage the encrypted keyring vault",
	}
	cmd.AddCommand(newStoreInitCmd(app))
	cmd.AddCommand(newStoreRecreateCmd(app))
	cmd.AddCommand(newStorePasswdCmd(app))
	return cmd
}

func newStoreInitCmd(app *appContext) *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Initialize a new encrypted keyring vault",
		RunE: func(_ *cobra.Command, _ []string) error {
			pass, err := ReadPassphrase("New keyring passphrase: ", app.passFD, "SKS_PASSPHRASE", true)
			if err != nil {
				return err
			}
			defer pass.Destroy()

			vault, err := sqlitevault.Init(app.cfg.Store.SQLite.Path, pass)
			if err != nil {
				return fmt.Errorf("init vault: %w", err)
			}
			_ = vault.Close()
			app.logger.Info("initialized vault", "path", app.cfg.Store.SQLite.Path)
			return nil
		},
	}
}

func newStoreRecreateCmd(app *appContext) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "recreate",
		Short: "Replace the existing keyring vault with a new empty encrypted vault",
		RunE: func(_ *cobra.Command, _ []string) error {
			if !force {
				if !term.IsTerminal(int(os.Stdin.Fd())) {
					return errors.New("refusing to recreate vault without --force in non-interactive mode")
				}
				fmt.Fprintf(os.Stderr, "This will permanently destroy the vault at %s. Continue? [y/N]: ", app.cfg.Store.SQLite.Path)
				answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
				if err != nil {
					return err
				}
				answer = strings.ToLower(strings.TrimSpace(answer))
				if answer != "y" && answer != "yes" {
					return errors.New("aborted")
				}
			}

			pass, err := ReadPassphrase("New keyring passphrase: ", app.passFD, "SKS_PASSPHRASE", true)
			if err != nil {
				return err
			}
			defer pass.Destroy()

			vault, err := sqlitevault.Recreate(app.cfg.Store.SQLite.Path, pass)
			if err != nil {
				return fmt.Errorf("recreate vault: %w", err)
			}
			_ = vault.Close()
			app.logger.Info("recreated vault", "path", app.cfg.Store.SQLite.Path)
			return nil
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")
	return cmd
}

func newStorePasswdCmd(app *appContext) *cobra.Command {
	var (
		newPassFD int = -1
		ifExists  bool
	)
	cmd := &cobra.Command{
		Use:   "passwd",
		Short: "Change the passphrase encrypting the keyring vault",
		RunE: func(_ *cobra.Command, _ []string) error {
			if ifExists {
				if _, err := os.Stat(app.cfg.Store.SQLite.Path); errors.Is(err, os.ErrNotExist) {
					app.logger.Debug("vault does not exist; skipping passwd", "path", app.cfg.Store.SQLite.Path)
					return nil
				}
			}

			curPass, err := ReadPassphrase("Current keyring passphrase: ", app.passFD, "SKS_PASSPHRASE", false)
			if err != nil {
				return err
			}
			defer curPass.Destroy()

			newPass, err := ReadPassphrase("New keyring passphrase: ", newPassFD, "SKS_NEW_PASSPHRASE", true)
			if err != nil {
				return err
			}
			defer newPass.Destroy()

			// Prefer rekeying a live daemon in place to avoid split-brain.
			if err := control.Rekey(app.cfg.Runtime.SocketPath, curPass, newPass); err == nil {
				app.logger.Info("vault passphrase updated via running daemon", "path", app.cfg.Store.SQLite.Path)
				return nil
			} else if !control.IsNotRunning(err) {
				return fmt.Errorf("rekey running daemon: %w", err)
			}

			vault, err := sqlitevault.Open(app.cfg.Store.SQLite.Path, curPass, false)
			if err != nil {
				return fmt.Errorf("open vault: %w", err)
			}
			defer vault.Close()

			if err := vault.Rekey(context.Background(), newPass); err != nil {
				return fmt.Errorf("rekey vault: %w", err)
			}
			app.logger.Info("vault passphrase updated", "path", app.cfg.Store.SQLite.Path)
			return nil
		},
	}
	cmd.Flags().IntVar(&newPassFD, "new-passphrase-fd", -1, "file descriptor to read the new vault passphrase from")
	cmd.Flags().BoolVar(&ifExists, "if-exists", false, "exit successfully if no vault exists")
	return cmd
}
