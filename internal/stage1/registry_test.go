package stage1

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const bundleV1 = "rules:\n- id: a.one\n  pattern: x\n"
const bundleV2 = "rules:\n- id: a.two\n  pattern: y\n"

// countingFetch serves body and counts the calls.
type countingFetch struct {
	body  string
	err   error
	calls int
}

func (c *countingFetch) fetch(context.Context) ([]byte, error) {
	c.calls++
	if c.err != nil {
		return nil, c.err
	}
	return []byte(c.body), nil
}

func TestRegistryPinFetchesOnceWithinMaxAge(t *testing.T) {
	dir := t.TempDir()
	f := &countingFetch{body: bundleV1}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	path, digest, err := pinRegistryRules(context.Background(), dir, now, f.fetch)
	if err != nil {
		t.Fatal(err)
	}
	if f.calls != 1 {
		t.Fatalf("first pin fetched %d times", f.calls)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != bundleV1 {
		t.Fatalf("pinned file = %q, %v", got, err)
	}
	if !strings.HasPrefix(filepath.Base(path), digest) {
		t.Fatalf("pinned file %s is not named by digest %s", path, digest)
	}

	_, again, err := pinRegistryRules(context.Background(), dir, now.Add(time.Hour), f.fetch)
	if err != nil {
		t.Fatal(err)
	}
	if f.calls != 1 || again != digest {
		t.Fatalf("second pin fetched again (calls=%d) or changed digest", f.calls)
	}
}

func TestRegistryPinRefreshesAfterMaxAge(t *testing.T) {
	dir := t.TempDir()
	f := &countingFetch{body: bundleV1}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	_, d1, err := pinRegistryRules(context.Background(), dir, now, f.fetch)
	if err != nil {
		t.Fatal(err)
	}

	f.body = bundleV2
	_, d2, err := pinRegistryRules(context.Background(), dir, now.Add(registryMaxAge+time.Hour), f.fetch)
	if err != nil {
		t.Fatal(err)
	}
	if f.calls != 2 {
		t.Fatalf("expired pin not refreshed (calls=%d)", f.calls)
	}
	if d1 == d2 {
		t.Fatal("new registry content kept the old digest")
	}
}

// When the registry cannot be reached, the last good pin still scans, but a
// missing pin is an error and never an empty ruleset.
func TestRegistryFallsBackToLastPinOnlyWhenPinned(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	down := &countingFetch{err: errors.New("offline")}
	if _, _, err := pinRegistryRules(context.Background(), dir, now, down.fetch); err == nil {
		t.Fatal("no pin and no network must be an error")
	}

	ok := &countingFetch{body: bundleV1}
	_, want, err := pinRegistryRules(context.Background(), dir, now, ok.fetch)
	if err != nil {
		t.Fatal(err)
	}
	_, got, err := pinRegistryRules(context.Background(), dir, now.Add(registryMaxAge+time.Hour), down.fetch)
	if err != nil {
		t.Fatalf("expired pin with registry down: %v", err)
	}
	if got != want {
		t.Fatalf("fell back to digest %s, want %s", got, want)
	}
}

// A pin whose file was edited no longer matches its digest and is not trusted.
func TestRegistryPinRejectsTamperedFile(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ok := &countingFetch{body: bundleV1}
	path, _, err := pinRegistryRules(context.Background(), dir, now, ok.fetch)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("rules:\n- id: evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, pinned := readRegistryPin(dir); pinned {
		t.Fatal("tampered pin still trusted")
	}
}

// A bundle with no rules would silently drop every registry rule, so it is
// refused whatever its syntax.
func TestRegistryRejectsEmptyRuleset(t *testing.T) {
	for _, body := range []string{"rules: []\n", "rules:\n", "rules:\n# none yet\n", `{"rules":[]}`} {
		if err := checkRegistryBundle([]byte(body)); err == nil {
			t.Errorf("accepted an empty ruleset %q", body)
		}
	}
}

// An empty registry answer must never replace a good pin, even after the pin
// has expired.
func TestRegistryNeverReplacesPinWithEmptyRuleset(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ok := &countingFetch{body: bundleV1}
	_, want, err := pinRegistryRules(context.Background(), dir, now, ok.fetch)
	if err != nil {
		t.Fatal(err)
	}

	empty := &countingFetch{body: "rules: []\n"}
	path, got, err := pinRegistryRules(context.Background(), dir, now.Add(registryMaxAge+time.Hour), empty.fetch)
	if err != nil {
		t.Fatalf("empty answer with a pin present: %v", err)
	}
	if got != want {
		t.Fatalf("empty answer replaced the pin: digest %s, want %s", got, want)
	}
	if body, err := os.ReadFile(path); err != nil || string(body) != bundleV1 {
		t.Fatalf("pinned file changed: %q, %v", body, err)
	}
}

// A fetch time in the future cannot be trusted, so the pin counts as expired.
func TestRegistryFutureTimestampIsExpired(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ok := &countingFetch{body: bundleV1}
	if _, _, err := pinRegistryRules(context.Background(), dir, now.Add(2*time.Hour), ok.fetch); err != nil {
		t.Fatal(err)
	}

	f := &countingFetch{body: bundleV2}
	_, d2, err := pinRegistryRules(context.Background(), dir, now, f.fetch)
	if err != nil {
		t.Fatal(err)
	}
	if f.calls != 1 {
		t.Fatalf("pin fetched in the future was trusted (calls=%d)", f.calls)
	}
	if d2 == "" {
		t.Fatal("no digest returned")
	}
}

// Without REDGREEN_CACHE_DIR or an OS cache directory, the ruleset and the
// trivy database are not stored inside the scanned project.
func TestNoUserCacheNeverFallsBackToProject(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", "")
	t.Setenv("HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	project := t.TempDir()
	r := NewRunner(&fakeDocker{}, NewCache(project))
	if _, _, err := r.pinRegistry(context.Background()); err == nil {
		t.Fatal("pinned a registry ruleset without a user cache")
	}
	if _, err := r.trivyDBDir(); err == nil {
		t.Fatal("resolved a trivy cache without a user cache")
	}
	if _, err := os.Stat(filepath.Join(project, ".redgreen")); err == nil {
		t.Fatal("state written inside the scanned project")
	}
}

func TestRegistryRejectsNonBundleBodies(t *testing.T) {
	for _, body := range []string{"<!doctype html><title>Redirecting</title>", "", "not: rules\n", `{"errors":[]}`} {
		if err := checkRegistryBundle([]byte(body)); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
	for _, body := range []string{bundleV1, `{"rules":[{"id":"a.one"}]}`} {
		if err := checkRegistryBundle([]byte(body)); err != nil {
			t.Errorf("refused a bundle %q: %v", body, err)
		}
	}
}

func TestOpengrepUsesPinnedRegistryWithoutNetwork(t *testing.T) {
	tool := opengrepSpec(t)
	if !tool.registry {
		t.Fatal("opengrep does not pin the registry ruleset")
	}
	if tool.network {
		t.Fatal("opengrep should not need network now that the ruleset is pinned")
	}
	if contains(tool.args, "auto") {
		t.Fatalf("opengrep args %v still download the registry ruleset", tool.args)
	}
	if !contains(tool.args, registryMount) {
		t.Fatalf("opengrep args %v do not load %s", tool.args, registryMount)
	}
}

// The pinned digest is part of the cache key: a changed registry ruleset
// runs the scanner again instead of reusing results.
func TestRegistryDigestChangesCacheKey(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())
	f := &fakeDocker{
		digests: map[string]string{"img/o:v1": "sha256:o"},
		reports: map[string]string{"img/o:v1": cleanReport},
	}
	reg := &countingFetch{body: bundleV1}
	r, _ := newTestRunner(t, f, []toolSpec{{name: "opengrep", image: "img/o:v1", rules: true, registry: true}})
	r.fetchRegistry = reg.fetch
	r.now = func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) }

	if _, err := r.Run(context.Background(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if n := f.runsFor("img/o:v1"); n != 1 {
		t.Fatalf("first run: container ran %d times", n)
	}
	if _, err := r.Run(context.Background(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if n := f.runsFor("img/o:v1"); n != 1 {
		t.Fatalf("same ruleset should reuse the cache, ran %d times", n)
	}

	reg.body = bundleV2
	// past the pin's age, so the registry is asked again
	r.now = func() time.Time {
		return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC).Add(registryMaxAge + time.Hour)
	}
	if _, err := r.Run(context.Background(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if n := f.runsFor("img/o:v1"); n != 2 {
		t.Fatalf("new ruleset reused old results (ran %d times)", n)
	}

	last := f.runs[len(f.runs)-1]
	var mounted bool
	for _, m := range last.Mounts {
		if m.Target == registryMount && m.ReadOnly {
			mounted = true
		}
	}
	if !mounted {
		t.Fatalf("pinned ruleset not mounted read-only at %s: %+v", registryMount, last.Mounts)
	}
}
