package stage1

import (
	"context"
	"testing"
)

// checkov reports files as "src/<path>" because of where the source is mounted.
func TestRunnerStripsCheckovMountPrefix(t *testing.T) {
	report := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"checkov"}},"results":[
 {"ruleId":"A","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/Dockerfile"},"region":{"startLine":1}}}]},
 {"ruleId":"B","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/src/Dockerfile"},"region":{"startLine":1}}}]}]}]}`
	fake := &fakeDocker{
		digests: map[string]string{"img/c:v1": "sha256:c"},
		reports: map[string]string{"img/c:v1": report},
	}
	r, _ := newTestRunner(t, fake, []toolSpec{{name: "checkov", image: "img/c:v1"}})
	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range res.Findings {
		got[f.RuleID] = f.Location.Path
	}
	if got["A"] != "Dockerfile" || got["B"] != "src/Dockerfile" {
		t.Fatalf("paths = %v", got)
	}
}
