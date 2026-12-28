// Package usercache finds redgreen's cache directory. It lives outside every
// scanned project, so nothing a project commits can write into it.
package usercache

import (
	"errors"
	"os"
	"path/filepath"
)

// Root returns redgreen's user cache directory: REDGREEN_CACHE_DIR if set,
// else the OS cache directory under redgreen/, else fallback. It is an error
// when none of those is available.
func Root(fallback string) (string, error) {
	if dir := os.Getenv("REDGREEN_CACHE_DIR"); dir != "" {
		return dir, nil
	}
	base, err := os.UserCacheDir()
	if err == nil && base != "" {
		return filepath.Join(base, "redgreen"), nil
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", errors.New("no cache directory")
}
