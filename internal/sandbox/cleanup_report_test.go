package sandbox

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRunReportsLeftoverContainers(t *testing.T) {
	dir := expressProject(t, `app.post("/orders", h);`)
	installedStage(t, dir)
	fd := &fakeDocker{probeOut: confirmedProbe(t), rmErr: errors.New("docker rm: permission denied")}
	targets := []Target{{FindingID: "f2", Path: "server.js", Line: 2}}

	_, err := Run(context.Background(), dir, fd, targets)
	if err == nil || !strings.Contains(err.Error(), "cleanup") {
		t.Fatalf("leftover containers went unreported: err = %v", err)
	}
}
