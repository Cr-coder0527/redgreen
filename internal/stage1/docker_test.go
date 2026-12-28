package stage1

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A fake docker CLI records each call and, for "run", blocks like a scanner
// would. Cancelling the run must remove that container by its own name.
func TestCancelledRunRemovesItsContainerByName(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls.log")
	bin := filepath.Join(dir, "docker")
	script := "#!/bin/sh\necho \"$@\" >> '" + calls + "'\n" +
		"if [ \"$1\" = run ]; then exec sleep 30; fi\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	d := &cliDocker{bin: bin, user: "1000:1000"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- d.Run(ctx, RunOptions{Image: "img/x:v1", Args: []string{"scan"}})
	}()
	// cancel only once the container has been started
	for i := 0; i < 500; i++ {
		if raw, _ := os.ReadFile(calls); strings.Contains(string(raw), "run ") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancelled run reported success")
	}

	raw, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	var name string
	var removed []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "run":
			for i, f := range fields {
				if f == "--name" && i+1 < len(fields) {
					name = fields[i+1]
				}
			}
		case "rm":
			removed = append(removed, line)
		}
	}
	if !strings.HasPrefix(name, "redgreen-") {
		t.Fatalf("run has no unique redgreen name: %q", raw)
	}
	if len(removed) != 1 || removed[0] != "rm -f "+name {
		t.Fatalf("removals = %q, want exactly rm -f %s", removed, name)
	}
}

func TestContainerNamesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		n := newContainerName()
		if seen[n] {
			t.Fatalf("duplicate container name %s", n)
		}
		seen[n] = true
	}
}
