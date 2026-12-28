package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestMarkProvenTakesConfirmedProofsOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
		t.Fatal(err)
	}
	proofs := `{"results":[{"result":{"findingId":"a","verdict":"confirmed"}},{"result":{"findingId":"b","verdict":"refuted"}}]}`
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "proofs.json"), []byte(proofs), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := []finding.Finding{{ID: "a"}, {ID: "b"}}
	if err := markProven(dir, fs); err != nil {
		t.Fatal(err)
	}
	if fs[0].Status != finding.StatusConfirmed || fs[1].Status == finding.StatusConfirmed {
		t.Fatalf("statuses: %q %q", fs[0].Status, fs[1].Status)
	}
	if c := countByStatus(fs); c.proven != 1 || c.dismissed != 0 {
		t.Fatalf("counts: %+v", c)
	}
}
