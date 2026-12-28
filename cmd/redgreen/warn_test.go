package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWarnSavedTestsOnlyWhenScriptsExist(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	warnSavedTests(&buf, dir, "pass --no-verify")
	if buf.Len() != 0 {
		t.Fatalf("warned with no saved tests: %q", buf.String())
	}

	if err := os.MkdirAll(filepath.Join(dir, ".redgreen", "tests"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "tests", "a.sh"), []byte("exit 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	warnSavedTests(&buf, dir, "pass --no-verify")
	got := buf.String()
	if !strings.HasPrefix(got, "warning: running shell scripts from ") || !strings.Contains(got, "pass --no-verify") {
		t.Fatalf("unexpected warning %q", got)
	}
}
