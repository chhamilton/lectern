package markdown

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// CleanCanonicalPath normalizes a repository-relative POSIX path, stripping leading slashes.
func CleanCanonicalPath(p string) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	trimmed = strings.TrimPrefix(trimmed, "/")
	if trimmed == "" {
		return "."
	}
	return path.Clean(trimmed)
}

// ReadRegularFile verifies absPath is a regular non-symlink file via Lstat before reading it.
func ReadRegularFile(absPath, displayPath string) ([]byte, error) {
	fi, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", displayPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: %s", displayPath)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("T1-PATH: non-regular file forbidden: %s", displayPath)
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", displayPath, err)
	}
	return data, nil
}

// WriteFileAtomic writes data to a temporary file in targetAbs's directory and atomically
// renames it over targetAbs, refusing to overwrite an existing symbolic link.
func WriteFileAtomic(targetAbs string, data []byte) error {
	if fi, err := os.Lstat(targetAbs); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("T1-PATH: refusing to overwrite symbolic link %s", targetAbs)
	}
	dir := filepath.Dir(targetAbs)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".lectern-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetAbs); err != nil {
		return err
	}
	cleanup = false
	return nil
}
