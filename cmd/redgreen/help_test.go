package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// --help is a request for usage, not a usage error, so it exits 0.
func TestHelpExitsZero(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "redgreen")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for _, arg := range []string{"--help", "-h"} {
		out, err := exec.Command(bin, arg).Output()
		if err != nil {
			t.Fatalf("redgreen %s: %v (want exit 0)", arg, err)
		}
		if !strings.HasPrefix(string(out), "usage: redgreen") {
			t.Errorf("redgreen %s stdout = %q, want usage text", arg, out)
		}
	}
}
