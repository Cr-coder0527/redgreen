// Package baseline reads and writes .redgreen-baseline.json, the file a
// project commits to accept the findings it already has. The file is read
// from the project, so it is untrusted: it is size-limited, refuses symlinks
// and must match the schema exactly.
//
// It records finding ids with the rule and path for readability. It never
// holds snippets, messages or secret values.
package baseline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/fingerprint"
)

// FileName is the baseline's name at the project root.
const FileName = ".redgreen-baseline.json"

// Version is the only schema version this build reads and writes.
const Version = 1

// MaxBytes caps the size of a baseline file.
const MaxBytes = 1 << 20

const (
	maxEntries = 10000
	maxText    = 1024
)

var idRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Finding is one accepted finding, for humans reading the file.
type Finding struct {
	ID   string `json:"id"`
	Rule string `json:"rule"`
	Path string `json:"path"`
}

// Suppression accepts one finding with a stated reason.
type Suppression struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// File is the baseline document.
type File struct {
	Version  int           `json:"version"`
	Findings []Finding     `json:"findings"`
	Suppress []Suppression `json:"suppress"`
}

// Path returns the baseline's location under a project directory.
func Path(dir string) string {
	return filepath.Join(dir, FileName)
}

// Load reads dir's baseline. A missing file is not an error: it returns nil.
func Load(dir string) (*File, error) {
	p := Path(dir)
	info, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("baseline: %s is a symlink", FileName)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("baseline: %s is not a regular file", FileName)
	}
	if info.Size() > MaxBytes {
		return nil, fmt.Errorf("baseline: %s is larger than %d bytes", FileName, MaxBytes)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("baseline: %s is larger than %d bytes", FileName, MaxBytes)
	}
	return Parse(data)
}

// Parse validates a baseline document. Unknown fields, trailing data, a
// wrong version, malformed ids, duplicate entries and a suppression without
// a reason are all errors.
func Parse(data []byte) (*File, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("baseline: parse: %w", err)
	}
	if dec.More() {
		return nil, errors.New("baseline: trailing data after the document")
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

func (f *File) validate() error {
	if f.Version != Version {
		return fmt.Errorf("baseline: version %d is not supported (want %d)", f.Version, Version)
	}
	if len(f.Findings) > maxEntries || len(f.Suppress) > maxEntries {
		return fmt.Errorf("baseline: more than %d entries", maxEntries)
	}
	seen := make(map[string]bool, len(f.Findings))
	for _, e := range f.Findings {
		if err := checkID(e.ID); err != nil {
			return err
		}
		if seen[e.ID] {
			return fmt.Errorf("baseline: finding %s listed twice", e.ID)
		}
		seen[e.ID] = true
		if len(e.Rule) > maxText || len(e.Path) > maxText {
			return fmt.Errorf("baseline: finding %s has an over-long rule or path", e.ID)
		}
	}
	suppressed := make(map[string]bool, len(f.Suppress))
	for _, s := range f.Suppress {
		if err := checkID(s.ID); err != nil {
			return err
		}
		if strings.TrimSpace(s.Reason) == "" {
			return fmt.Errorf("baseline: suppression of %s has no reason", s.ID)
		}
		if len(s.Reason) > maxText {
			return fmt.Errorf("baseline: suppression of %s has an over-long reason", s.ID)
		}
		if suppressed[s.ID] {
			return fmt.Errorf("baseline: suppression of %s listed twice", s.ID)
		}
		suppressed[s.ID] = true
	}
	return nil
}

func checkID(id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("baseline: %q is not a finding id", id)
	}
	return nil
}

// Contains reports whether id is an accepted finding.
func (f *File) Contains(id string) bool {
	if f == nil {
		return false
	}
	for _, e := range f.Findings {
		if e.ID == id {
			return true
		}
	}
	return false
}

// Suppressed returns the reason id is suppressed, if it is.
func (f *File) Suppressed(id string) (string, bool) {
	if f == nil {
		return "", false
	}
	for _, s := range f.Suppress {
		if s.ID == id {
			return s.Reason, true
		}
	}
	return "", false
}

// Build returns the baseline for findings. Suppressions in prev are carried
// over unchanged, including those whose finding is no longer reported.
func Build(findings []finding.Finding, prev *File) *File {
	out := &File{Version: Version, Findings: []Finding{}, Suppress: []Suppression{}}
	for _, f := range findings {
		out.Findings = append(out.Findings, Finding{
			ID:   f.ID,
			Rule: f.RuleID,
			Path: fingerprint.NormalizePath(f.Location.Path),
		})
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.ID < b.ID
	})
	if prev != nil {
		out.Suppress = append(out.Suppress, prev.Suppress...)
		sort.SliceStable(out.Suppress, func(i, j int) bool {
			return out.Suppress[i].ID < out.Suppress[j].ID
		})
	}
	return out
}

// Save writes f to dir's baseline file. It refuses to write through a
// symlink, and checks the document before writing it.
func Save(dir string, f *File) error {
	if err := f.validate(); err != nil {
		return err
	}
	p := Path(dir)
	if info, err := os.Lstat(p); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("baseline: %s is a symlink, refusing to write through it", FileName)
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxBytes {
		return fmt.Errorf("baseline: document would be larger than %d bytes", MaxBytes)
	}
	return os.WriteFile(p, data, 0o644)
}
