package stage1

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// gatedDocker holds each container for lat and records how many ran at once.
type gatedDocker struct {
	lat    time.Duration
	mu     sync.Mutex
	active int
	max    int
}

func (g *gatedDocker) ImageDigest(_ context.Context, image string) (string, error) {
	return "sha256:" + image, nil
}

func (g *gatedDocker) Run(_ context.Context, _ RunOptions) error {
	g.mu.Lock()
	g.active++
	if g.active > g.max {
		g.max = g.active
	}
	g.mu.Unlock()
	time.Sleep(g.lat)
	g.mu.Lock()
	g.active--
	g.mu.Unlock()
	return nil
}

// Scanners are independent containers, so they overlap, but never more than
// maxParallelTools at once because each may take 2 GB.
func TestRunnerRunsToolsConcurrentlyWithCap(t *testing.T) {
	var specs []toolSpec
	for i := 0; i < 2*maxParallelTools+1; i++ {
		specs = append(specs, toolSpec{name: fmt.Sprintf("t%d", i), image: fmt.Sprintf("img/t%d:v1", i)})
	}
	g := &gatedDocker{lat: 50 * time.Millisecond}
	r := NewRunner(g, NewCache(t.TempDir()))
	r.tools = specs
	r.commitHash = func(string) string { return "deadbeef" }

	if _, err := r.Run(context.Background(), t.TempDir()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if g.max < 2 {
		t.Fatalf("scanners never overlapped (max concurrent %d)", g.max)
	}
	if g.max > maxParallelTools {
		t.Fatalf("%d scanners ran at once, cap is %d", g.max, maxParallelTools)
	}
}

// Results merge in tool order whatever order the containers finish in.
func TestRunnerKeepsToolOrderWhenParallel(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a", "img/b:v2": "sha256:b"},
		reports: map[string]string{"img/a:v1": toolAReport, "img/b:v2": toolBReport},
	}
	r, _ := newTestRunner(t, fake, []toolSpec{
		{name: "toola", image: "img/a:v1"},
		{name: "toolb", image: "img/b:v2"},
	})
	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Ran) != 2 || res.Ran[0] != "toola" || res.Ran[1] != "toolb" {
		t.Fatalf("Ran = %v, want [toola toolb]", res.Ran)
	}
}
