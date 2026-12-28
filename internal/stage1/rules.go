package stage1

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"os"
	"path/filepath"
)

// redgreenRules is redgreen's own opengrep ruleset. It ships inside the
// binary and is mounted read-only into the opengrep container next to the
// registry rules.
//
//go:embed rules/redgreen.yaml
var redgreenRules []byte

// The scanner configs below are redgreen's own. Scanners read config files
// from the scanned tree by default, so a project could silence its own
// findings; each scanner is pointed at these copies instead.
//
//go:embed rules/gitleaks.toml
var gitleaksConfig []byte

//go:embed rules/osv.toml
var osvConfig []byte

//go:embed rules/checkov.yaml
var checkovConfig []byte

// Names of the files inside the mounted rules directory.
const (
	rulesFile    = "redgreen.yaml"
	gitleaksFile = "gitleaks.toml"
	osvFile      = "osv.toml"
	checkovFile  = "checkov.yaml"
	// emptyFile is mounted over a project's .gitleaksignore so gitleaks
	// reads no ignore entries from the scanned tree.
	emptyFile = "empty"
)

// ruleFile is one file of the mounted rules directory.
type ruleFile struct {
	name    string
	content []byte
}

// ruleFiles lists everything staged into the rules directory, in a fixed
// order so rulesVersion is stable.
func ruleFiles() []ruleFile {
	return []ruleFile{
		{rulesFile, redgreenRules},
		{gitleaksFile, gitleaksConfig},
		{osvFile, osvConfig},
		{checkovFile, checkovConfig},
		{emptyFile, nil},
	}
}

// rulesVersion is a short digest of the embedded rules and configs. It joins
// the tool version in the cache key, so a change to any of them never reuses
// results produced by older files.
func rulesVersion() string {
	h := sha256.New()
	for _, f := range ruleFiles() {
		h.Write([]byte(f.name))
		h.Write([]byte{0})
		h.Write(f.content)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// writeRules stages the embedded rules and configs in dir, the directory the
// runner mounts read-only into the scanners.
func writeRules(dir string) error {
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	for _, f := range ruleFiles() {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.content, 0o644); err != nil {
			return err
		}
	}
	return nil
}
