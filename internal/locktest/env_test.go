package locktest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Saved tests come from the repository, so they must not see CI secrets.
func TestShellExecutorHidesEnvironment(t *testing.T) {
	t.Setenv("CI_SECRET", "value")
	code, out, err := shellExecutor(context.Background(), t.TempDir(), []string{"sh", "-c", `test -z "${CI_SECRET:-}"`})
	if err != nil || code != 0 {
		t.Fatalf("secret visible to test script: code=%d err=%v %s", code, err, out)
	}
}

// A script must not read the user's home directory (git credentials, docker
// config, ssh keys). HOME is an empty directory that is removed after the run.
func TestShellExecutorUsesEmptyHome(t *testing.T) {
	real := t.TempDir()
	if err := os.WriteFile(filepath.Join(real, ".git-credentials"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", real)
	code, out, err := shellExecutor(context.Background(), t.TempDir(),
		[]string{"sh", "-c", `printf '%s\n' "$HOME"; ls -A "$HOME" | wc -l`})
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v out=%s", code, err, out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("unexpected output %q", out)
	}
	if lines[0] == real {
		t.Fatalf("script ran with the real HOME %s", real)
	}
	if strings.TrimSpace(lines[1]) != "0" {
		t.Fatalf("script HOME is not empty: %s", lines[1])
	}
	if _, err := os.Stat(lines[0]); !os.IsNotExist(err) {
		t.Fatalf("test HOME %s was not removed (stat err %v)", lines[0], err)
	}
}

// status.json names the script; a symlink there must not make verify run a
// file from anywhere else.
func TestVerifyRefusesSymlinkedScript(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.sh")
	if err := os.WriteFile(outside, []byte("touch "+filepath.Join(dir, "marker")+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	tests := filepath.Join(dir, ".redgreen", "tests")
	if err := os.MkdirAll(tests, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(tests, "x.sh")); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal([]map[string]string{{"findingId": "x", "path": ".redgreen/tests/x.sh", "state": "red"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tests, "status.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Runner{exec: shellExecutor}).Verify(context.Background(), dir); err == nil {
		t.Fatal("symlinked test was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "marker")); !os.IsNotExist(err) {
		t.Fatalf("symlinked script ran (stat err %v)", err)
	}
}
