package generator

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// A flagged value moved to another file is still there: the test stays red.
func TestPresentScriptsStayRedWhenFileMoves(t *testing.T) {
	for _, kind := range []string{"secret-regex", "pattern"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			body := "name = \"x\"\nkey = \"AKIAQZ5X6W7V8U9T0S1R\"\n"
			if err := os.WriteFile(filepath.Join(dir, "a.env"), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			res := proof.Result{Reproducer: &proof.Reproducer{Kind: kind, Files: map[string]string{
				"path": "a.env", "pattern": "AKIA[0-9A-Z]{16}", "line": "2",
			}}}
			test, err := New().Generate(context.Background(), dir, finding.Finding{ID: "f"}, res)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(dir, "a.env"), filepath.Join(dir, "moved.env")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "t.sh")
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("moved file passed as fixed: %s", out)
			}
		})
	}
}
