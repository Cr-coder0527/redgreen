package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
)

// writeVerifyProject lays out a project whose saved status lists one test
// per script body, so verify runs real shell scripts.
func writeVerifyProject(t *testing.T, bodies map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	tests := filepath.Join(dir, ".redgreen", "tests")
	if err := os.MkdirAll(tests, 0o755); err != nil {
		t.Fatal(err)
	}
	var states []locktest.Saved
	for name, body := range bodies {
		rel := filepath.ToSlash(filepath.Join(".redgreen", "tests", name))
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		states = append(states, locktest.Saved{FindingID: name, Path: rel, State: locktest.StateRed})
	}
	b, err := json.Marshal(states)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tests, "status.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLockVerifyExitsNonZeroWhileRed(t *testing.T) {
	dir := writeVerifyProject(t, map[string]string{
		"still-there.sh": "#!/bin/sh\necho still present >&2\nexit 1\n",
	})
	if code := runLock(context.Background(), []string{"--verify", dir}); code == 0 {
		t.Fatal("lock --verify exited 0 with a red test; CI cannot gate on it")
	}
}

func TestLockVerifyExitsZeroWhenGreen(t *testing.T) {
	dir := writeVerifyProject(t, map[string]string{
		"fixed.sh": "#!/bin/sh\necho fixed\nexit 0\n",
	})
	if code := runLock(context.Background(), []string{"--verify", dir}); code != 0 {
		t.Fatalf("lock --verify exit = %d with all tests green, want 0", code)
	}
}

func TestLockVerifyExitsNonZeroWhenOneOfManyRed(t *testing.T) {
	dir := writeVerifyProject(t, map[string]string{
		"fixed.sh":   "#!/bin/sh\nexit 0\n",
		"broken.sh":  "#!/bin/sh\nexit 1\n",
		"also-ok.sh": "#!/bin/sh\nexit 0\n",
	})
	if code := runLock(context.Background(), []string{"--verify", dir}); code == 0 {
		t.Fatal("lock --verify exited 0 with one red test among green ones")
	}
}

// A finding that cannot be locked must not stop the others, but the run
// still exits non-zero so CI sees it.
func TestLockExitsNonZeroWhenAFindingFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
		t.Fatal(err)
	}
	proofs := `[{"findingId":"no-target","verdict":"confirmed","reproducer":{"kind":"pattern","files":{}}}]`
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "proofs.json"), []byte(proofs), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runLock(context.Background(), []string{dir}); code == 0 {
		t.Fatal("lock exited 0 although a finding could not be locked")
	}
}
