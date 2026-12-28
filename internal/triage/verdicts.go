package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

// promptVersion names the instructions buildPrompt sends. Bump it whenever
// they change, so verdicts made under older instructions are not reused.
const promptVersion = "1"

// VerdictCache keeps AI verdicts between runs. Keep it in redgreen's user
// cache, never in the scanned project: a committed or hand-edited file there
// could dismiss a finding. A nil cache reuses nothing.
type VerdictCache struct {
	dir string
}

func NewVerdictCache(dir string) *VerdictCache {
	return &VerdictCache{dir: dir}
}

func (c *VerdictCache) load(key string) (verdict, bool) {
	if c == nil {
		return verdict{}, false
	}
	raw, err := os.ReadFile(filepath.Join(c.dir, key+".json"))
	if err != nil {
		return verdict{}, false
	}
	var v verdict
	if err := json.Unmarshal(raw, &v); err != nil || v.ID == "" {
		return verdict{}, false
	}
	return v, true
}

// save is best effort: a failed write only means the next run asks the model
// again.
func (c *VerdictCache) save(key string, v verdict) {
	if c == nil {
		return
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	if err := os.MkdirAll(c.dir, 0o755); err != nil {
		return
	}
	tmp, err := os.CreateTemp(c.dir, ".tmp-*")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	_ = os.Rename(tmp.Name(), filepath.Join(c.dir, key+".json"))
}

// verdictKey covers the finding ID, the redacted text sent to the model, the
// model label, the prompt version and the scanned tree state. The tree state
// matters because the model may read files beyond the finding's context.
func verdictKey(model, tree string, item promptFinding) string {
	raw, _ := json.Marshal(item)
	h := sha256.New()
	h.Write([]byte("triage\x00" + promptVersion + "\x00" + model + "\x00" + tree + "\x00"))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
