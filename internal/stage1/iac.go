package stage1

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// iacMarkerBytes caps how much of a YAML or JSON file is read when looking
// for infrastructure markers. Larger files count as infrastructure.
const iacMarkerBytes = 64 << 10

// iacMarkers are text that a Kubernetes, CloudFormation or ARM template
// carries near its top. A YAML or JSON file with none of them is not checked
// as infrastructure.
var iacMarkers = []string{
	"apiVersion:", `"apiVersion"`,
	"AWSTemplateFormatVersion", "Resources:", `"Resources"`,
	"deploymentTemplate",
}

// hasInfrastructure reports whether the tree holds any file checkov checks.
// It errs towards true: a missed template would make a clean scan look clean.
// The .git and .redgreen directories are left out; redgreen's own state is
// never a finding.
func hasInfrastructure(root string) bool {
	found := false
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == stateDir {
				return filepath.SkipDir
			}
			return nil
		}
		if isInfrastructureFile(root, p, d.Name()) {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func isInfrastructureFile(root, p, name string) bool {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".tf"), strings.HasSuffix(lower, ".tf.json"),
		strings.HasSuffix(lower, ".bicep"), strings.HasSuffix(lower, ".dockerfile"),
		strings.HasPrefix(lower, "dockerfile"), strings.HasPrefix(lower, "containerfile"),
		lower == ".gitlab-ci.yml", lower == "chart.yaml", lower == "serverless.yml",
		lower == "serverless.yaml":
		return true
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	ext := filepath.Ext(lower)
	if ext != ".yml" && ext != ".yaml" && ext != ".json" {
		return false
	}
	slashRel := filepath.ToSlash(rel)
	if strings.HasPrefix(slashRel, ".github/workflows/") || slashRel == ".circleci/config.yml" {
		return true
	}
	return hasIaCMarker(p)
}

// hasIaCMarker reads the start of a file and looks for a template marker.
// A file larger than the read cap is treated as infrastructure: padding can
// push a marker past the cap, and a clean verdict on it would be wrong.
func hasIaCMarker(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false
	}
	if info.Size() > iacMarkerBytes {
		return true
	}
	head, err := io.ReadAll(io.LimitReader(f, iacMarkerBytes))
	if err != nil {
		return false
	}
	text := string(head)
	for _, m := range iacMarkers {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}
