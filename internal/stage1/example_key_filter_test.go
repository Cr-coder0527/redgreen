package stage1

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A docs page that quotes only published example keys is not a leak, but a
// real key on the same line still is.
func TestRunnerDropsPublishedExampleKeyFindings(t *testing.T) {
	example := "AKIA" + "IOSFODNN7EXAMPLE"
	real := "AKIA" + "QZ5X6W7V8U9T0S1R"
	src := strings.Join([]string{
		`export const docs = "` + example + `"`,
		`export const both = "` + example + ` ` + real + `"`,
		`export const live = "` + real + `"`,
	}, "\n") + "\n"

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lib", "docs.ts"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	fake := &fakeDocker{
		digests: map[string]string{"img/g:v1": "sha256:g"},
		reports: map[string]string{"img/g:v1": gitleaksReportAt(1, 2, 3)},
	}
	r, _ := newTestRunner(t, fake, []toolSpec{{name: "gitleaks", image: "img/g:v1"}})

	res, err := r.Run(context.Background(), dir)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var lines []int
	for _, f := range res.Findings {
		lines = append(lines, f.Location.StartLine)
	}
	if fmt.Sprint(lines) != "[2 3]" {
		t.Fatalf("reported lines = %v, want [2 3] (docs-only line 1 suppressed)", lines)
	}
}

func gitleaksReportAt(lines ...int) string {
	var results []string
	for _, n := range lines {
		results = append(results, fmt.Sprintf(`{"ruleId": "generic-api-key", "level": "error", "message": {"text": "key"},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "lib/docs.ts"}, "region": {"startLine": %d}}}]}`, n))
	}
	return `{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": [` +
		strings.Join(results, ",") + `]}]}`
}
