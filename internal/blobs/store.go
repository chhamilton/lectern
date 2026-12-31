package blobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chhamilton/lectern/internal/markdown"
)

// Default limits for sidecar archival blobs.
const (
	DefaultMaxBlobBytes  int64 = 25 << 20      // 25 MiB per upload
	DefaultMaxTotalBytes int64 = 5 * (1 << 30) // 5 GiB total store quota
)

// Structured blob store sentinel errors.
var (
	ErrEmptyBlob       = errors.New("empty blob payload")
	ErrBlobTooLarge    = errors.New("blob exceeds max_blob_size_bytes")
	ErrQuotaExceeded   = errors.New("blob store total quota exceeded")
	ErrUnsupportedMIME = errors.New("unsupported blob Content-Type")
	ErrInvalidHash     = errors.New("invalid SHA-256 digest")
	ErrSecretDetected  = errors.New("T1-SECRET: potential secret detected in textual blob")
)

// SecretDetectedError wraps zero-entropy T1-SECRET diagnostics raised before a textual blob is committed.
type SecretDetectedError struct {
	Diagnostics []markdown.Diagnostic
}

func (e *SecretDetectedError) Error() string {
	return ErrSecretDetected.Error() + ": " + e.Detail()
}

func (e *SecretDetectedError) Unwrap() error {
	return ErrSecretDetected
}

// Detail formats the redacted diagnostic summary for structured logging.
func (e *SecretDetectedError) Detail() string {
	parts := make([]string, 0, len(e.Diagnostics))
	for _, d := range e.Diagnostics {
		parts = append(parts, fmt.Sprintf("[%s] %s: %s", d.RuleID, d.Path, d.Message))
	}
	return strings.Join(parts, "; ")
}

var validSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// DefaultAllowedMIMEs lists MIME media types accepted by POST /api/v1/blobs by default.
var DefaultAllowedMIMEs = []string{
	"application/pdf",
	"application/epub+zip",
	"application/json",
	"text/plain",
	"text/markdown",
	"text/html",
	"text/csv",
	"image/png",
	"image/jpeg",
	"image/webp",
}

// PutResult describes a stored or deduplicated archival blob.
type PutResult struct {
	BlobSHA256   string `json:"blob_sha256"`
	Bytes        int64  `json:"bytes"`
	Mime         string `json:"mime"`
	Deduplicated bool   `json:"deduplicated"`
}

// Store manages content-addressed binary blobs under <root>/sha256/<aa>/<bb>/<sha256>.
type Store struct {
	Root          string
	MaxBlobBytes  int64
	MaxTotalBytes int64
	allowedMIMEs  map[string]struct{}
	usedBytes     atomic.Int64
	mu            sync.Mutex // serializes quota check + atomic commit
}

// Opts configures a blob Store.
type Opts struct {
	Root          string
	MaxBlobBytes  int64
	MaxTotalBytes int64
	AllowedMIMEs  []string
}

// NewStore initializes the sidecar blob directory hierarchy under opts.Root and seeds usedBytes once.
func NewStore(opts Opts) (*Store, error) {
	if strings.TrimSpace(opts.Root) == "" {
		return nil, errors.New("blobs root directory is required")
	}
	absRoot, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, err
	}
	for _, sub := range []string{"sha256", ".tmp"} {
		if err := os.MkdirAll(filepath.Join(absRoot, sub), 0o755); err != nil {
			return nil, fmt.Errorf("init blobs dir %s: %w", sub, err)
		}
	}
	maxBlob := opts.MaxBlobBytes
	if maxBlob <= 0 {
		maxBlob = DefaultMaxBlobBytes
	}
	maxTotal := opts.MaxTotalBytes
	if maxTotal <= 0 {
		maxTotal = DefaultMaxTotalBytes
	}
	mimes := opts.AllowedMIMEs
	if len(mimes) == 0 {
		mimes = DefaultAllowedMIMEs
	}
	allowed := make(map[string]struct{}, len(mimes))
	for _, m := range mimes {
		norm := strings.ToLower(strings.TrimSpace(m))
		if norm != "" {
			allowed[norm] = struct{}{}
		}
	}
	initialBytes, err := scanDirectoryBytes(filepath.Join(absRoot, "sha256"))
	if err != nil {
		return nil, fmt.Errorf("scan initial blob usage: %w", err)
	}
	st := &Store{
		Root:          absRoot,
		MaxBlobBytes:  maxBlob,
		MaxTotalBytes: maxTotal,
		allowedMIMEs:  allowed,
	}
	st.usedBytes.Store(initialBytes)
	return st, nil
}

func scanDirectoryBytes(dir string) (int64, error) {
	var total int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		total += fi.Size()
		return nil
	})
	return total, err
}

// NormalizeMIME parses and validates Content-Type against the store's MIME allowlist.
func (s *Store) NormalizeMIME(contentType string) (string, error) {
	raw := strings.TrimSpace(contentType)
	if raw == "" {
		return "", fmt.Errorf("%w: empty Content-Type", ErrUnsupportedMIME)
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsupportedMIME, err)
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if _, ok := s.allowedMIMEs[mediaType]; !ok {
		return "", fmt.Errorf("%w: %s", ErrUnsupportedMIME, mediaType)
	}
	return mediaType, nil
}

// PathFor returns the absolute filesystem path for a validated 64-char lowercase hex SHA-256 digest.
func (s *Store) PathFor(sha256Hex string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	if !validSHA256Re.MatchString(h) {
		return "", fmt.Errorf("%w: %q", ErrInvalidHash, sha256Hex)
	}
	return filepath.Join(s.Root, "sha256", h[:2], h[2:4], h), nil
}

// Has reports whether a regular non-symlink blob with sha256Hex exists in the store.
func (s *Store) Has(sha256Hex string) bool {
	p, err := s.PathFor(sha256Hex)
	if err != nil {
		return false
	}
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

// TotalBytes returns the tracked total disk bytes currently stored under <root>/sha256/.
func (s *Store) TotalBytes() (int64, error) {
	return s.usedBytes.Load(), nil
}

// PutStream streams r to a temporary file while computing its SHA-256 digest, enforces MIME
// allowlist, per-blob size cap, and total store quota, and atomically commits into sha256/<aa>/<bb>/<hash>.
// On deduplication of an existing blob, it touches mtime (os.Chtimes) to protect against concurrent GC sweeps.
func (s *Store) PutStream(ctx context.Context, r io.Reader, contentType string) (*PutResult, error) {
	mediaType, err := s.NormalizeMIME(contentType)
	if err != nil {
		return nil, err
	}

	tmpDir := filepath.Join(s.Root, ".tmp")
	tmpFile, err := os.CreateTemp(tmpDir, "blob-*")
	if err != nil {
		return nil, fmt.Errorf("create temp blob: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(r, s.MaxBlobBytes+1)
	written, copyErr := copyWithContext(ctx, io.MultiWriter(tmpFile, hasher), limited)
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return nil, copyErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if written == 0 {
		return nil, ErrEmptyBlob
	}
	if written > s.MaxBlobBytes {
		return nil, ErrBlobTooLarge
	}

	// Gate 2: Scan textual blobs (declared or sniffed) before committing to sha256/.
	if bDiags, berr := markdown.ScanTextualBlobFile("blob", tmpPath, mediaType, s.MaxBlobBytes); berr != nil {
		return nil, berr
	} else if len(bDiags) > 0 {
		return nil, &SecretDetectedError{Diagnostics: bDiags}
	}

	digest := hex.EncodeToString(hasher.Sum(nil))
	finalPath, err := s.PathFor(digest)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if fi, serr := os.Lstat(finalPath); serr == nil {
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("T1-PATH: non-regular file at blob destination %s", digest)
		}
		now := time.Now()
		if err := os.Chtimes(finalPath, now, now); err != nil {
			return nil, fmt.Errorf("refresh deduplicated blob mtime: %w", err)
		}
		return &PutResult{
			BlobSHA256:   digest,
			Bytes:        written,
			Mime:         mediaType,
			Deduplicated: true,
		}, nil
	}

	if s.usedBytes.Load()+written > s.MaxTotalBytes {
		if rescanned, rerr := scanDirectoryBytes(filepath.Join(s.Root, "sha256")); rerr == nil {
			s.usedBytes.Store(rescanned)
		}
		if s.usedBytes.Load()+written > s.MaxTotalBytes {
			return nil, ErrQuotaExceeded
		}
	}

	if err := os.MkdirAll(filepath.Dir(finalPath), 0o755); err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpPath, 0o444); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return nil, err
	}
	cleanup = false
	s.usedBytes.Add(written)

	return &PutResult{
		BlobSHA256:   digest,
		Bytes:        written,
		Mime:         mediaType,
		Deduplicated: false,
	}, nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}
