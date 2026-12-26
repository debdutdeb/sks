package prompt

import (
	"context"
	"errors"
	"testing"

	"github.com/debdutdeb/sks/internal/config"
)

func TestExecPrompterSuccessAndErrorEnv(t *testing.T) {
	p, err := New(config.PromptConfig{
		Mode:    "exec",
		Command: []string{"/bin/sh", "-c", `test "$SKS_PROMPT_ERROR" = "retry" && echo "secret-value"`},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	sec, err := p.Prompt(context.Background(), Request{
		Title: "Unlock",
		Error: "retry",
	})
	if err != nil {
		t.Fatalf("Prompt failed: %v", err)
	}
	defer sec.Destroy()
	if got := sec.StringValue(); got != "secret-value" {
		t.Fatalf("expected secret-value, got %q", got)
	}
}

func TestExecPrompterCancelAndEmpty(t *testing.T) {
	cancelP := &ExecPrompter{Command: []string{"/bin/sh", "-c", "exit 1"}}
	if _, err := cancelP.Prompt(context.Background(), Request{}); !errors.Is(err, ErrCancelled) {
		t.Fatalf("expected ErrCancelled on non-zero exit, got %v", err)
	}

	emptyP := &ExecPrompter{Command: []string{"/bin/sh", "-c", "printf '\\n'"}}
	if _, err := emptyP.Prompt(context.Background(), Request{}); !errors.Is(err, ErrCancelled) {
		t.Fatalf("expected ErrCancelled on empty output, got %v", err)
	}
}

func TestNewInvalidModeAndEmptyCommand(t *testing.T) {
	if _, err := New(config.PromptConfig{Mode: "unknown"}); err == nil {
		t.Fatalf("expected error for unknown mode")
	}
	if _, err := New(config.PromptConfig{Mode: "exec"}); err == nil {
		t.Fatalf("expected error for empty exec command")
	}
	p, err := New(config.PromptConfig{Mode: "pinentry", PinentryBinary: "pinentry-curses"})
	if err != nil {
		t.Fatalf("expected pinentry prompter, got err=%v", err)
	}
	if _, ok := p.(*PinentryPrompter); !ok {
		t.Fatalf("expected *PinentryPrompter, got %T", p)
	}
}
