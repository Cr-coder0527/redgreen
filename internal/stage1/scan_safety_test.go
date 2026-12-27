package stage1

import (
	"context"
	"errors"
	"testing"
)

// A scanner killed after it wrote an empty report must not pass as clean.
func TestRunnerKilledEmptyReportIsNotCleanOrCached(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/k:v1": "sha256:k"},
		reports: map[string]string{"img/k:v1": cleanReport},
		runErr:  map[string]error{"img/k:v1": errors.New("docker run img/k:v1: signal: killed")},
	}
	specs := []toolSpec{{name: "toolc", image: "img/k:v1"}}
	r, _ := newTestRunner(t, fake, specs)
	dir := t.TempDir()

	res, err := r.Run(context.Background(), dir)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Ran) != 0 {
		t.Fatalf("killed scanner recorded as ran: %v", res.Ran)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Tool != "toolc" {
		t.Fatalf("Skipped = %v, want toolc", res.Skipped)
	}

	if _, err := r.Run(context.Background(), dir); err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if n := fake.runsFor("img/k:v1"); n != 2 {
		t.Fatalf("container ran %d times, want 2: failed run must not be cached", n)
	}
}

const stateReport = `{
  "version": "2.1.0",
  "runs": [{"tool": {"driver": {"name": "tools"}},
    "results": [
      {"ruleId": "R-1", "level": "error", "message": {"text": "a"},
       "locations": [{"physicalLocation": {
         "artifactLocation": {"uri": "/src/.redgreen/findings.sarif"},
         "region": {"startLine": 1}}}]},
      {"ruleId": "R-2", "level": "error", "message": {"text": "b"},
       "locations": [{"physicalLocation": {
         "artifactLocation": {"uri": ".redgreen/tests/lock.sh"},
         "region": {"startLine": 1}}}]},
      {"ruleId": "R-3", "level": "error", "message": {"text": "c"},
       "locations": [{"physicalLocation": {
         "artifactLocation": {"uri": ".redgreen-notes/todo.txt"},
         "region": {"startLine": 1}}}]},
      {"ruleId": "R-4", "level": "error", "message": {"text": "d"},
       "locations": [{"physicalLocation": {
         "artifactLocation": {"uri": "/src/app/main.go"},
         "region": {"startLine": 1}}}]}
    ]}]
}`

// Scanners read the whole tree, so results inside .redgreen/ are dropped
// whatever the project's git or ignore files say.
func TestRunnerDropsFindingsInsideStateDir(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/s:v1": "sha256:s"},
		reports: map[string]string{"img/s:v1": stateReport},
	}
	r, _ := newTestRunner(t, fake, []toolSpec{{name: "tools", image: "img/s:v1"}})

	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var paths []string
	for _, f := range res.Findings {
		paths = append(paths, f.Location.Path)
	}
	if len(paths) != 2 || paths[0] != ".redgreen-notes/todo.txt" || paths[1] != "app/main.go" {
		t.Fatalf("finding paths = %v, want [.redgreen-notes/todo.txt app/main.go]", paths)
	}
}
