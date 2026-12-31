package markdown

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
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

func validateRelUnder(relPath string) (string, error) {
	slash := strings.TrimSpace(strings.ReplaceAll(relPath, "\\", "/"))
	if slash == "" || strings.HasPrefix(slash, "/") {
		return "", fmt.Errorf("T1-PATH: path %q must be non-empty and repository-relative", relPath)
	}
	clean := path.Clean(slash)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("T1-PATH: path %q escapes repository root", relPath)
	}
	return clean, nil
}

// CheckNoSymlinkComponentsRoot validates every existing intermediate directory and leaf segment
// of rel under root using Lstat, rejecting symlinks, non-directory intermediates, and non-regular leaves.
func CheckNoSymlinkComponentsRoot(root *os.Root, rel string) error {
	clean, err := validateRelUnder(rel)
	if err != nil {
		return err
	}
	parts := strings.Split(clean, "/")
	prefix := ""
	for i, seg := range parts {
		if prefix == "" {
			prefix = seg
		} else {
			prefix += "/" + seg
		}
		fi, serr := root.Lstat(prefix)
		if errors.Is(serr, os.ErrNotExist) {
			return nil
		}
		if serr != nil {
			return serr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("T1-PATH: symbolic link forbidden: %s", prefix)
		}
		if i < len(parts)-1 && !fi.IsDir() {
			return fmt.Errorf("T1-PATH: non-directory path component: %s", prefix)
		}
		if i == len(parts)-1 && !fi.Mode().IsRegular() {
			return fmt.Errorf("T1-PATH: non-regular file forbidden: %s", prefix)
		}
	}
	return nil
}

// ReadRegularFileUnder reads relPath strictly beneath repoRoot via os.OpenRoot,
// rejecting symlinks on any intermediate or leaf path component.
func ReadRegularFileUnder(repoRoot, relPath string) ([]byte, error) {
	clean, err := validateRelUnder(relPath)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open root %s: %w", clean, err)
	}
	defer func() { _ = root.Close() }()
	if err := CheckNoSymlinkComponentsRoot(root, clean); err != nil {
		return nil, err
	}
	data, err := root.ReadFile(clean)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", clean, err)
	}
	return data, nil
}

// WriteFileAtomicUnder atomically writes data to relPath strictly beneath repoRoot via os.OpenRoot,
// rejecting symlinks on any intermediate directory or leaf target component.
func WriteFileAtomicUnder(repoRoot, relPath string, data []byte) error {
	clean, err := validateRelUnder(relPath)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := CheckNoSymlinkComponentsRoot(root, clean); err != nil {
		return err
	}
	dir := path.Dir(clean)
	if dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpRel := ".lectern-tmp-" + hex.EncodeToString(rnd[:])
	if dir != "." {
		tmpRel = dir + "/" + tmpRel
	}
	f, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpRel)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpRel, clean); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// RemoveRegularFileUnder deletes relPath strictly beneath repoRoot via os.OpenRoot,
// rejecting symlinks on any intermediate or leaf component.
func RemoveRegularFileUnder(repoRoot, relPath string) error {
	clean, err := validateRelUnder(relPath)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := CheckNoSymlinkComponentsRoot(root, clean); err != nil {
		return err
	}
	return root.Remove(clean)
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
