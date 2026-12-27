package locktest

import (
	"context"
	"testing"
)

// Saved tests come from the repository, so they must not see CI secrets.
func TestShellExecutorHidesEnvironment(t *testing.T) {
	t.Setenv("CI_SECRET", "value")
	code, out, err := shellExecutor(context.Background(), t.TempDir(), []string{"sh", "-c", `test -z "${CI_SECRET:-}"`})
	if err != nil || code != 0 {
		t.Fatalf("secret visible to test script: code=%d err=%v %s", code, err, out)
	}
}
