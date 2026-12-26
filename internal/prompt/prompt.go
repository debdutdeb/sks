package prompt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/twpayne/go-pinentry/v4"

	"github.com/debdutdeb/sks/internal/config"
	"github.com/debdutdeb/sks/internal/secret"
)

// ErrCancelled indicates the user dismissed or cancelled the unlock prompt.
var ErrCancelled = errors.New("prompt cancelled by user")

// Request describes a single passphrase prompt shown to the user.
type Request struct {
	Title       string
	Description string
	Prompt      string
	Error       string
	WindowID    string
}

// Prompter asks the user for a vault passphrase via a GUI/external prompt.
type Prompter interface {
	Prompt(ctx context.Context, req Request) (*secret.Bytes, error)
}

// New constructs a Prompter according to cfg.
func New(cfg config.PromptConfig) (Prompter, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "", "exec":
		if len(cfg.Command) == 0 || strings.TrimSpace(cfg.Command[0]) == "" {
			return nil, errors.New("prompt.command must not be empty when prompt.mode is exec")
		}
		cmd := make([]string, len(cfg.Command))
		copy(cmd, cfg.Command)
		return &ExecPrompter{Command: cmd}, nil
	case "pinentry":
		return &PinentryPrompter{Binary: cfg.PinentryBinary}, nil
	default:
		return nil, fmt.Errorf("unsupported prompt.mode %q (expected exec or pinentry)", cfg.Mode)
	}
}

// ExecPrompter runs an external askpass command (e.g. rofi -dmenu -password)
// and reads the passphrase from its stdout. A non-zero exit code signals cancellation.
type ExecPrompter struct {
	Command []string
}

// Prompt runs Command with prompt metadata in environment variables (and -mesg for rofi on retry).
func (p *ExecPrompter) Prompt(ctx context.Context, req Request) (*secret.Bytes, error) {
	if len(p.Command) == 0 || p.Command[0] == "" {
		return nil, errors.New("exec prompter command is empty")
	}

	args := make([]string, len(p.Command)-1)
	copy(args, p.Command[1:])
	if req.Error != "" && filepath.Base(p.Command[0]) == "rofi" {
		args = append(args, "-mesg", req.Error)
	}

	cmd := exec.CommandContext(ctx, p.Command[0], args...)
	cmd.Env = append(os.Environ(),
		"SKS_PROMPT_TITLE="+req.Title,
		"SKS_PROMPT_DESC="+req.Description,
		"SKS_PROMPT_LABEL="+req.Prompt,
		"SKS_PROMPT_ERROR="+req.Error,
		"SKS_WINDOW_ID="+req.WindowID,
	)

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	raw := stdout.Bytes()
	defer clear(raw)

	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, ErrCancelled
		}
		return nil, fmt.Errorf("run prompt command %q: %w", p.Command[0], err)
	}

	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) == 0 {
		return nil, ErrCancelled
	}
	return secret.NewBytes(trimmed), nil
}

// PinentryPrompter delegates passphrase prompting to pinentry via the Assuan protocol.
type PinentryPrompter struct {
	Binary string
}

// Prompt invokes pinentry's GETPIN command and returns the entered passphrase.
func (p *PinentryPrompter) Prompt(ctx context.Context, req Request) (*secret.Bytes, error) {
	if ctx.Err() != nil {
		return nil, ErrCancelled
	}

	title := req.Title
	if title == "" {
		title = "sks"
	}
	desc := req.Description
	if desc == "" {
		desc = "Enter passphrase to unlock keyring"
	}
	label := req.Prompt
	if label == "" {
		label = "Passphrase:"
	}

	opts := []pinentry.ClientOption{
		pinentry.WithTitle(title),
		pinentry.WithDesc(desc),
		pinentry.WithPrompt(label),
	}
	if p.Binary != "" {
		opts = append(opts, pinentry.WithBinaryName(p.Binary))
	}
	if req.Error != "" {
		opts = append(opts, pinentry.WithError(req.Error))
	}
	if display := os.Getenv("DISPLAY"); display != "" {
		opts = append(opts, pinentry.WithOption("display="+display))
	}

	client, err := pinentry.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("start pinentry: %w", err)
	}
	defer client.Close()

	type result struct {
		pin pinentry.GetPINResult
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, gerr := client.GetPIN()
		done <- result{pin: res, err: gerr}
	}()

	select {
	case <-ctx.Done():
		_ = client.Close()
		return nil, ErrCancelled
	case r := <-done:
		if r.err != nil {
			if pinentry.IsCancelled(r.err) {
				return nil, ErrCancelled
			}
			return nil, fmt.Errorf("pinentry GetPIN: %w", r.err)
		}
		if r.pin.PIN == "" {
			return nil, ErrCancelled
		}
		return secret.NewString(r.pin.PIN), nil
	}
}
