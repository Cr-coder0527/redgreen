package main

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
)

var npmLockfiles = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"}

// unlockedManifests lists the package.json files that declare dependencies but
// have no lockfile beside or above them. The dependency scanners read lockfiles,
// so without one they report nothing for that package.
func unlockedManifests(root string) []string {
	var out []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", "vendor", ".git", ".redgreen":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "package.json" || !d.Type().IsRegular() || !declaresDependencies(path) || hasLockfile(root, filepath.Dir(path)) {
			return nil
		}
		if rel, err := filepath.Rel(root, path); err == nil {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	return out
}

func declaresDependencies(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var m struct {
		Dependencies    map[string]any `json:"dependencies"`
		DevDependencies map[string]any `json:"devDependencies"`
	}
	return json.Unmarshal(data, &m) == nil && len(m.Dependencies)+len(m.DevDependencies) > 0
}

// hasLockfile looks in dir and its parents up to root, where a workspace keeps
// the lockfile for its members.
func hasLockfile(root, dir string) bool {
	root = filepath.Clean(root)
	for {
		for _, name := range npmLockfiles {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				return true
			}
		}
		parent := filepath.Dir(dir)
		if dir == root || parent == dir {
			return false
		}
		dir = parent
	}
}
