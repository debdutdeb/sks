package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitWritesFileAndHonorsLevel(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "nested", "sks.log")
	logger, closeFn, err := Init(logPath, "warn")
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	logger.Info("should-not-appear")
	logger.Warn("visible-warning", "k", "v")
	if err := closeFn(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	content := string(data)
	if strings.Contains(content, "should-not-appear") {
		t.Fatalf("info log leaked at warn level: %q", content)
	}
	if !strings.Contains(content, "visible-warning") {
		t.Fatalf("expected warn log in file, got %q", content)
	}
}

func TestParseLevelInvalid(t *testing.T) {
	if _, err := ParseLevel("verbose"); err == nil {
		t.Fatalf("expected error for invalid level")
	}
}
