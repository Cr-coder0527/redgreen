package stage1

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestHasInfrastructure(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"empty", nil, false},
		{"code only", map[string]string{"main.go": "package main", "package.json": `{"name":"x"}`}, false},
		{"terraform", map[string]string{"infra/main.tf": "resource \"x\" \"y\" {}"}, true},
		{"terraform json", map[string]string{"main.tf.json": "{}"}, true},
		{"dockerfile", map[string]string{"services/api/Dockerfile": "FROM alpine"}, true},
		{"named dockerfile", map[string]string{"Dockerfile.prod": "FROM alpine"}, true},
		{"kubernetes manifest", map[string]string{"deploy/app.yaml": "apiVersion: apps/v1\nkind: Deployment\n"}, true},
		{"cloudformation json", map[string]string{"cf/stack.json": `{"AWSTemplateFormatVersion":"2010-09-09"}`}, true},
		{"github workflow", map[string]string{".github/workflows/ci.yml": "on: push\n"}, true},
		{"gitlab ci", map[string]string{".gitlab-ci.yml": "stages: []\n"}, true},
		{"circleci config", map[string]string{".circleci/config.yml": "version: 2.1\njobs:\n  build:\n    machine: true\n"}, true},
		{"padded cloudformation json", map[string]string{"cf/big.json": strings.Repeat(" ", iacMarkerBytes+1) + `{"AWSTemplateFormatVersion":"2010-09-09"}`}, true},
		{"padded privileged pod", map[string]string{"k8s/pod.yaml": "# " + strings.Repeat("x", iacMarkerBytes+1) + "\napiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - securityContext:\n      privileged: true\n"}, true},
		{"oversize plain yaml", map[string]string{"config/big.yaml": strings.Repeat("a: 1\n", iacMarkerBytes)}, true},
		{"plain yaml", map[string]string{"config/app.yaml": "name: app\nport: 8080\n"}, false},
		{"state dir is not the project", map[string]string{".redgreen/tests/x.tf": "resource {}"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hasInfrastructure(writeTree(t, c.files)); got != c.want {
				t.Fatalf("hasInfrastructure = %v, want %v", got, c.want)
			}
		})
	}
}

// A tool with nothing to check is neither run nor reported as skipped, so a
// clean scan without it still counts as complete.
func TestRunnerSkipsInapplicableToolWithoutSkip(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a"},
		reports: map[string]string{"img/a:v1": toolAReport},
	}
	none := func(string) bool { return false }
	r, _ := newTestRunner(t, fake, []toolSpec{
		{name: "toola", image: "img/a:v1"},
		{name: "checkov", image: "img/c:v1", appliesTo: none},
	})
	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 0 {
		t.Fatalf("inapplicable tool reported as skipped: %v", res.Skipped)
	}
	if len(res.NotApplicable) != 1 || res.NotApplicable[0] != "checkov" {
		t.Fatalf("NotApplicable = %v, want [checkov]", res.NotApplicable)
	}
	if fake.runsFor("img/c:v1") != 0 {
		t.Fatal("inapplicable tool was run")
	}
	if len(res.Ran) != 1 || res.Ran[0] != "toola" {
		t.Fatalf("Ran = %v", res.Ran)
	}
}
