package proof

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReadFileRejectsSymlinkedDirectory(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "go.sum"), []byte("example.com/m v1.0.0 h1:x=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "deps")); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(dir, "deps/go.sum"); err == nil {
		t.Fatal("readFile followed a symlinked directory out of the project")
	}
}

func TestReadFileRejectsSymlinkedFile(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(target, []byte("hidden\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(dir, "notes.txt"); err == nil {
		t.Fatal("readFile followed a symlinked file out of the project")
	}
}

func TestProveDoesNotReadThroughSymlinkedDirectory(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	lock := `{"packages": {"node_modules/lodash": {"version": "4.17.20"}}}`
	if err := os.WriteFile(filepath.Join(outside, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "app")); err != nil {
		t.Fatal(err)
	}
	f := depFinding("osv-scanner", "app/package-lock.json",
		"Package: lodash\nInstalled Version: 4.17.20\nFixed Version: 4.17.21")
	res, err := depOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict == VerdictConfirmed {
		t.Fatalf("confirmed a finding from a file outside the project: %s", res.Evidence)
	}
}

func TestReadFileStillReadsRealSource(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(dir, "src/a.go"); err != nil {
		t.Fatalf("real file: %v", err)
	}
}
