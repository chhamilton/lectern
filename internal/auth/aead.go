package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Cookie names for HTTPS (`__Host-` prefix per RFC 6265bis) vs loopback plain-HTTP dev/test.
const (
	HostSessionCookieName = "__Host-lectern_session"
	HostOIDCTxCookieName  = "__Host-lectern_oidc_tx"
	DevSessionCookieName  = "lectern_session"
	DevOIDCTxCookieName   = "lectern_oidc_tx"
)

// CookieNames returns the session and OIDC transaction cookie names and Secure flag for publicBaseURL.
// Production HTTPS deployments always emit __Host- cookies with Secure=true, Path="/", and empty Domain.
func CookieNames(publicBaseURL string) (sessionName, oidcTxName string, secure bool) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(publicBaseURL)), "https://") {
		return HostSessionCookieName, HostOIDCTxCookieName, true
	}
	return DevSessionCookieName, DevOIDCTxCookieName, false
}

// LoadOrGenerateCookieKey loads a 32-byte AES-256-GCM key from path, or atomically generates one with mode 0600.
func LoadOrGenerateCookieKey(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		return key, nil
	}
	if st, err := os.Stat(path); err == nil {
		if st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("insecure permissions %04o on cookie secret key %s (must not be group/world accessible)", st.Mode().Perm(), path)
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, rerr
		}
		raw := strings.TrimSpace(string(data))
		if decoded, derr := base64.RawURLEncoding.DecodeString(raw); derr == nil && len(decoded) == 32 {
			return decoded, nil
		}
		if len(data) == 32 {
			return data, nil
		}
		return nil, fmt.Errorf("invalid cookie secret key length in %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	encoded := []byte(base64.RawURLEncoding.EncodeToString(key) + "\n")
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return key, nil
}

// AEADSealer encrypts and authenticates short-lived browser cookies using AES-256-GCM bound to cookie-name AAD.
type AEADSealer struct {
	gcm cipher.AEAD
}

// NewAEADSealer constructs an AES-256-GCM sealer from a 32-byte key.
func NewAEADSealer(key []byte) (*AEADSealer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("AEAD key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &AEADSealer{gcm: gcm}, nil
}

// Seal encrypts plaintext with random 96-bit nonce and additional authenticated data aad.
func (s *AEADSealer) Seal(aad string, plaintext []byte) (string, error) {
	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := s.gcm.Seal(nonce, nonce, plaintext, []byte(aad))
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// Open verifies and decrypts a base64url token sealed with aad.
func (s *AEADSealer) Open(aad, token string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(token))
	if err != nil {
		return nil, ErrUnauthorized
	}
	ns := s.gcm.NonceSize()
	if len(raw) <= ns {
		return nil, ErrUnauthorized
	}
	pt, err := s.gcm.Open(nil, raw[:ns], raw[ns:], []byte(aad))
	if err != nil {
		return nil, ErrUnauthorized
	}
	return pt, nil
}

// VerifyCSRF compares expectedCSRF and providedCSRF in constant time, rejecting empty tokens.
func VerifyCSRF(expectedCSRF, providedCSRF string) bool {
	exp := strings.TrimSpace(expectedCSRF)
	got := strings.TrimSpace(providedCSRF)
	if exp == "" || len(exp) != len(got) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(exp), []byte(got)) == 1
}

// ValidateBrowserMutationOrigin enforces Sec-Fetch-Site and Origin/Referer same-origin checks on state-changing browser POSTs.
func ValidateBrowserMutationOrigin(r *http.Request, publicBaseURL string, allowedOrigins []string) error {
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs != "" && sfs != "same-origin" {
		return fmt.Errorf("cross-site browser request blocked (Sec-Fetch-Site=%s)", sfs)
	}

	allowed := make(map[string]struct{}, len(allowedOrigins)+1)
	addOrigin := func(raw string) {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Scheme != "" && u.Host != "" {
			allowed[strings.ToLower(u.Scheme+"://"+u.Host)] = struct{}{}
		}
	}
	addOrigin(publicBaseURL)
	for _, o := range allowedOrigins {
		addOrigin(o)
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if strings.EqualFold(origin, "null") && sfs == "same-origin" {
			// Fall through to Referer verification when present.
		} else {
			u, err := url.Parse(origin)
			if err != nil || u.Scheme == "" || u.Host == "" {
				return errors.New("malformed Origin header")
			}
			if _, ok := allowed[strings.ToLower(u.Scheme+"://"+u.Host)]; !ok {
				return fmt.Errorf("Origin %q not allowed", origin)
			}
			return nil
		}
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return errors.New("malformed Referer header")
		}
		if _, ok := allowed[strings.ToLower(u.Scheme+"://"+u.Host)]; !ok {
			return fmt.Errorf("Referer origin not allowed")
		}
	}
	return nil
}
