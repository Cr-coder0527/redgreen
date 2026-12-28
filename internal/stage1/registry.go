package stage1

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The opengrep registry ruleset is what "--config auto" runs. Left to the
// container, opengrep downloads it on every scan into a tmpfs it throws away,
// and the scan needs network. Instead redgreen fetches it once, pins the bytes
// under the user cache by SHA-256, and mounts that file read-only. The digest
// joins the cache key, so a new ruleset never reuses older results.

const (
	registryURL = "https://semgrep.dev/c/auto"
	// registryMaxAge bounds how long a pinned ruleset is used before the
	// registry is asked again, so new rules still reach the scans.
	registryMaxAge  = 7 * 24 * time.Hour
	registryMaxSize = 64 << 20
	// registryMount is where the pinned file appears in the container. It
	// must sit at the container root: opengrep names rules after the parent
	// directory of a config file, and the registry rules carry no prefix.
	registryMount   = "/registry-auto.yaml"
	registryPinFile = "current.json"
)

// registryFetch returns the registry ruleset bytes as the registry serves them.
type registryFetch func(ctx context.Context) ([]byte, error)

// registryPin records which pinned file is current and when it was fetched.
type registryPin struct {
	Digest  string    `json:"digest"`
	Fetched time.Time `json:"fetched"`
}

// fetchRegistryRules downloads the registry bundle. Redirects are followed.
// A body that is not a rules bundle, such as an HTML error page, is refused,
// so it can never be pinned.
func fetchRegistryRules(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, registryURL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, registryMaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > registryMaxSize {
		return nil, errors.New("registry ruleset is too large")
	}
	if err := checkRegistryBundle(data); err != nil {
		return nil, err
	}
	return data, nil
}

// checkRegistryBundle accepts only a non-empty rules bundle, as YAML or as the
// JSON form the registry may serve (JSON is valid YAML). Error pages, other
// text and an empty ruleset must not be pinned: each would break scans for a
// week or silently drop every registry rule.
func checkRegistryBundle(data []byte) error {
	body := bytes.TrimSpace(data)
	if bytes.HasPrefix(body, []byte(`{`)) {
		var doc struct {
			Rules []json.RawMessage `json:"rules"`
		}
		if json.Unmarshal(body, &doc) == nil && len(doc.Rules) > 0 {
			return nil
		}
		return errors.New("registry did not return a rules bundle with rules")
	}
	if yamlRulesPresent(body) {
		return nil
	}
	return errors.New("registry did not return a rules bundle with rules")
}

// yamlRulesPresent reports whether a block-style "rules:" key is followed by
// at least one list item. An inline list such as "rules: []" never counts.
func yamlRulesPresent(body []byte) bool {
	lines := strings.Split(string(body), "\n")
	for i, line := range lines {
		if strings.TrimRight(line, " \t\r") != "rules:" {
			continue
		}
		for _, next := range lines[i+1:] {
			trimmed := strings.TrimLeft(next, " \t")
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			return strings.HasPrefix(trimmed, "- ") || trimmed == "-"
		}
		return false
	}
	return false
}

// pinRegistryRules returns the path and digest of the ruleset to scan with.
// A pin younger than registryMaxAge is used as is. Otherwise the registry is
// fetched and pinned. When that fetch fails, the last good pin is used, and
// only a missing pin is an error.
func pinRegistryRules(ctx context.Context, dir string, now time.Time, fetch registryFetch) (string, string, error) {
	pin, pinned := readRegistryPin(dir)
	// a fetch time in the future cannot be trusted, so it counts as expired
	if age := now.Sub(pin.Fetched); pinned && age >= 0 && age < registryMaxAge {
		return filepath.Join(dir, pin.Digest+".yaml"), pin.Digest, nil
	}
	data, err := fetch(ctx)
	if err == nil {
		err = checkRegistryBundle(data)
	}
	if err != nil {
		if pinned {
			return filepath.Join(dir, pin.Digest+".yaml"), pin.Digest, nil
		}
		return "", "", err
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	path := filepath.Join(dir, digest+".yaml")
	if err := writeFileAtomic(path, data); err != nil {
		return "", "", err
	}
	raw, err := json.Marshal(registryPin{Digest: digest, Fetched: now.UTC()})
	if err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(filepath.Join(dir, registryPinFile), raw); err != nil {
		return "", "", err
	}
	return path, digest, nil
}

// readRegistryPin reports the current pin, but only when its file is present
// and still hashes to the recorded digest.
func readRegistryPin(dir string) (registryPin, bool) {
	var pin registryPin
	raw, err := os.ReadFile(filepath.Join(dir, registryPinFile))
	if err != nil || json.Unmarshal(raw, &pin) != nil || pin.Digest == "" {
		return registryPin{}, false
	}
	data, err := os.ReadFile(filepath.Join(dir, pin.Digest+".yaml"))
	if err != nil {
		return registryPin{}, false
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != pin.Digest {
		return registryPin{}, false
	}
	return pin, true
}

// writeFileAtomic writes via a temp file in the same directory, so a reader
// never sees a partly written pin.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
