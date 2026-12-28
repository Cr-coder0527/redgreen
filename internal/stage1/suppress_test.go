package stage1

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNeutralizedMountsBreakInlineIgnores(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	for name, body := range map[string]string{
		"main.tf":  "#trivy:ignore:*\n#tfsec:ignore:x\nresource {}\n",
		"clean.tf": "resource {}\n",
	} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mounts, err := neutralizedMounts(src, dir, []string{"trivy:ignore", "tfsec:ignore"})
	if err != nil {
		t.Fatal(err)
	}
	if len(mounts) != 1 || mounts[0].Target != "/src/main.tf" || !mounts[0].ReadOnly {
		t.Fatalf("mounts: %+v", mounts)
	}
	got, _ := os.ReadFile(mounts[0].Source)
	if string(got) != "#trivy-ignore:*\n#tfsec-ignore:x\nresource {}\n" {
		t.Fatalf("copy: %q", got)
	}
}
