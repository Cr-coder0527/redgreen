// Package usercache finds redgreen's cache directory. It lives outside every
// scanned project, so nothing a project commits can write into it.
package usercache

import (
	"errors"
	"os"
	"path/filepath"
)

// Root returns redgreen's user cache directory: REDGREEN_CACHE_DIR if set,
// else the OS cache directory under redgreen/. It is an error when neither is
// available; there is no fallback into a scanned project.
func Root() (string, error) {
	if dir := os.Getenv("REDGREEN_CACHE_DIR"); dir != "" {
		return dir, nil
	}
	base, err := os.UserCacheDir()
	if err == nil && base != "" {
		return filepath.Join(base, "redgreen"), nil
	}
	return "", errors.New("no user cache directory: set REDGREEN_CACHE_DIR")
}
