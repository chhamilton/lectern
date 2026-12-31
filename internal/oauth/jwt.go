package oauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// DefaultAccessTokenTTL is the 15-minute lifetime of embedded OAuth 2.1 JWT access tokens.
const DefaultAccessTokenTTL = 15 * time.Minute

// AccessTokenClaims represents verified claims inside a Lectern OAuth 2.1 JWT access token (typ: at+jwt).
type AccessTokenClaims struct {
	Issuer     string   `json:"iss"`
	Subject    string   `json:"sub"`
	Audience   string   `json:"aud"`
	IssuedAt   int64    `json:"iat"`
	NotBefore  int64    `json:"nbf"`
	ExpiresAt  int64    `json:"exp"`
	JTI        string   `json:"jti"`
	GrantID    string   `json:"gid"` // refresh token family_id (or standalone grant UUID)
	ClientID   string   `json:"cid"`
	Scope      string   `json:"scope"`
	TrustLevel string   `json:"trust,omitempty"`
	ScopesList []string `json:"-"`
}

// Signer signs and verifies asymmetric OAuth 2.1 JWT access tokens using EdDSA (Ed25519, default) or ES256 (ECDSA P-256).
type Signer struct {
	alg      string // "EdDSA" | "ES256"
	kid      string // deterministic base64url SHA-256 RFC 7638 JWK thumbprint
	edPriv   ed25519.PrivateKey
	edPub    ed25519.PublicKey
	ecPriv   *ecdsa.PrivateKey
	ecPub    *ecdsa.PublicKey
	jwksJSON []byte
}

// LoadOrGenerateSigner loads an Ed25519 or ECDSA P-256 signing key from pemPath,
// or atomically generates a fresh mode-0600 Ed25519 PKCS#8 PEM key on first boot.
func LoadOrGenerateSigner(pemPath string) (*Signer, error) {
	if strings.TrimSpace(pemPath) != "" {
		if st, err := os.Stat(pemPath); err == nil {
			if st.Mode().Perm()&0o077 != 0 {
				return nil, fmt.Errorf("insecure permissions %04o on oauth signing key %s (must not be group/world accessible)", st.Mode().Perm(), pemPath)
			}
			data, rerr := os.ReadFile(pemPath)
			if rerr != nil {
				return nil, fmt.Errorf("read oauth signing key %s: %w", pemPath, rerr)
			}
			return ParseSignerPEM(data)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat oauth signing key %s: %w", pemPath, err)
		}
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 signing key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	if strings.TrimSpace(pemPath) != "" {
		if err := os.MkdirAll(filepath.Dir(pemPath), 0o700); err != nil {
			return nil, err
		}
		tmp := pemPath + ".tmp"
		f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(pemBytes); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return nil, err
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			return nil, err
		}
		if err := os.Rename(tmp, pemPath); err != nil {
			_ = os.Remove(tmp)
			return nil, err
		}
	}
	return ParseSignerPEM(pemBytes)
}

// ParseSignerPEM parses a PKCS#8 or SEC1 EC PEM private key into a Signer (strictly Ed25519 or P-256).
func ParseSignerPEM(pemBytes []byte) (*Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found in OAuth signing key")
	}
	var parsed any
	var err error
	if block.Type == "EC PRIVATE KEY" {
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	} else {
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			parsed, err = x509.ParseECPrivateKey(block.Bytes)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("parse OAuth signing key: %w", err)
	}

	switch k := parsed.(type) {
	case ed25519.PrivateKey:
		pub := k.Public().(ed25519.PublicKey)
		xB64 := base64.RawURLEncoding.EncodeToString(pub)
		// RFC 7638 canonical lexicographical JWK thumbprint input for OKP: {"crv","kty","x"}.
		thumbInput := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, xB64)
		sum := sha256.Sum256([]byte(thumbInput))
		kid := base64.RawURLEncoding.EncodeToString(sum[:])
		jwks, _ := json.Marshal(map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP",
				"crv": "Ed25519",
				"alg": "EdDSA",
				"use": "sig",
				"kid": kid,
				"x":   xB64,
			}},
		})
		return &Signer{
			alg:      "EdDSA",
			kid:      kid,
			edPriv:   k,
			edPub:    pub,
			jwksJSON: jwks,
		}, nil

	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("unsupported ECDSA curve for OAuth signing key (expected P-256 for ES256)")
		}
		xB64 := base64.RawURLEncoding.EncodeToString(pad32(k.PublicKey.X))
		yB64 := base64.RawURLEncoding.EncodeToString(pad32(k.PublicKey.Y))
		// RFC 7638 canonical lexicographical JWK thumbprint input for EC: {"crv","kty","x","y"}.
		thumbInput := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, xB64, yB64)
		sum := sha256.Sum256([]byte(thumbInput))
		kid := base64.RawURLEncoding.EncodeToString(sum[:])
		jwks, _ := json.Marshal(map[string]any{
			"keys": []map[string]any{{
				"kty": "EC",
				"crv": "P-256",
				"alg": "ES256",
				"use": "sig",
				"kid": kid,
				"x":   xB64,
				"y":   yB64,
			}},
		})
		return &Signer{
			alg:      "ES256",
			kid:      kid,
			ecPriv:   k,
			ecPub:    &k.PublicKey,
			jwksJSON: jwks,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported OAuth signing key type %T (expected Ed25519 or ECDSA P-256)", parsed)
	}
}

func pad32(n *big.Int) []byte {
	out := make([]byte, 32)
	b := n.Bytes()
	if len(b) >= 32 {
		copy(out, b[len(b)-32:])
	} else {
		copy(out[32-len(b):], b)
	}
	return out
}

// Alg returns the active JWS algorithm ("EdDSA" or "ES256").
func (s *Signer) Alg() string { return s.alg }

// KID returns the deterministic RFC 7638 SHA-256 JWK thumbprint key ID.
func (s *Signer) KID() string { return s.kid }

// JWKSJSON returns the serialized public JWK Set document.
func (s *Signer) JWKSJSON() []byte { return s.jwksJSON }

// MintAccessToken signs a short-lived RFC 9068 `at+jwt` access token embedding jti, gid, and cid.
func (s *Signer) MintAccessToken(now time.Time, ttl time.Duration, issuer, subject, audience, jti, gid, cid, trust string, scopes []string) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = DefaultAccessTokenTTL
	}
	nowUTC := now.UTC()
	exp := nowUTC.Add(ttl)

	hdrBytes, _ := json.Marshal(map[string]string{
		"alg": s.alg,
		"typ": "at+jwt",
		"kid": s.kid,
	})
	claims := AccessTokenClaims{
		Issuer:     issuer,
		Subject:    subject,
		Audience:   audience,
		IssuedAt:   nowUTC.Unix(),
		NotBefore:  nowUTC.Unix(),
		ExpiresAt:  exp.Unix(),
		JTI:        jti,
		GrantID:    gid,
		ClientID:   cid,
		Scope:      strings.Join(scopes, " "),
		TrustLevel: trust,
	}
	clmBytes, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(clmBytes)
	var sig []byte
	switch s.alg {
	case "EdDSA":
		sig = ed25519.Sign(s.edPriv, []byte(signingInput))
	case "ES256":
		digest := sha256.Sum256([]byte(signingInput))
		r, sv, serr := ecdsa.Sign(rand.Reader, s.ecPriv, digest[:])
		if serr != nil {
			return "", time.Time{}, serr
		}
		sig = make([]byte, 64)
		copy(sig[:32], pad32(r))
		copy(sig[32:], pad32(sv))
	default:
		return "", time.Time{}, errors.New("uninitialized signer")
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), exp, nil
}

// VerifyAccessToken cryptographically verifies rawJWT and validates iss, aud, exp, nbf, jti, gid, and cid.
func (s *Signer) VerifyAccessToken(now time.Time, rawJWT, expectedIssuer, expectedAudience string) (*AccessTokenClaims, error) {
	if len(rawJWT) == 0 || len(rawJWT) > 8192 {
		return nil, errors.New("invalid JWT length")
	}
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed JWT structure")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("malformed JWT header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New("invalid JWT header JSON")
	}
	if hdr.Alg != s.alg || hdr.KID != s.kid {
		return nil, errors.New("JWT algorithm or kid mismatch")
	}
	if !strings.EqualFold(strings.TrimSpace(hdr.Typ), "at+jwt") {
		return nil, errors.New("JWT typ header must be at+jwt")
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("malformed JWT signature")
	}
	signingInput := parts[0] + "." + parts[1]
	switch s.alg {
	case "EdDSA":
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(s.edPub, []byte(signingInput), sig) {
			return nil, errors.New("invalid EdDSA JWT signature")
		}
	case "ES256":
		if len(sig) != 64 {
			return nil, errors.New("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sig[:32])
		sv := new(big.Int).SetBytes(sig[32:])
		digest := sha256.Sum256([]byte(signingInput))
		if !ecdsa.Verify(s.ecPub, digest[:], r, sv) {
			return nil, errors.New("invalid ES256 JWT signature")
		}
	default:
		return nil, errors.New("unsupported signer algorithm")
	}

	clmBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("malformed JWT payload")
	}
	// Decode aud flexibly (RFC 7519 allows string or []string) while requiring exact expectedAudience match.
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(clmBytes, &rawMap); err != nil {
		return nil, errors.New("invalid JWT claims JSON")
	}
	audMatched := false
	if audRaw, ok := rawMap["aud"]; ok {
		var singleAud string
		if json.Unmarshal(audRaw, &singleAud) == nil {
			audMatched = singleAud == expectedAudience
		} else {
			var multiAud []string
			if json.Unmarshal(audRaw, &multiAud) == nil {
				audMatched = slices.Contains(multiAud, expectedAudience)
			}
		}
	}
	if !audMatched {
		return nil, errors.New("JWT audience mismatch (token passthrough rejected)")
	}
	delete(rawMap, "aud")
	sanitizedPayload, _ := json.Marshal(rawMap)

	var claims AccessTokenClaims
	if err := json.Unmarshal(sanitizedPayload, &claims); err != nil {
		return nil, errors.New("invalid JWT claim types")
	}
	claims.Audience = expectedAudience

	nowUnix := now.UTC().Unix()
	if claims.Issuer != expectedIssuer {
		return nil, errors.New("JWT issuer mismatch")
	}
	if nowUnix >= claims.ExpiresAt {
		return nil, errors.New("JWT expired")
	}
	if claims.NotBefore > nowUnix+5 {
		return nil, errors.New("JWT not yet valid")
	}
	if strings.TrimSpace(claims.JTI) == "" || strings.TrimSpace(claims.GrantID) == "" || strings.TrimSpace(claims.ClientID) == "" || strings.TrimSpace(claims.Subject) == "" {
		return nil, errors.New("JWT missing required jti/gid/cid/sub claims")
	}
	for _, sc := range strings.Fields(claims.Scope) {
		if sc != "offline_access" {
			claims.ScopesList = append(claims.ScopesList, sc)
		}
	}
	return &claims, nil
}

// RevocationCache maintains in-memory revoked client IDs (cid), refresh families (gid), and JTIs
// for O(1) instant invalidation of live 15-minute JWT access tokens without per-request SQLite queries.
type RevocationCache struct {
	mu       sync.RWMutex
	clients  map[string]struct{}
	families map[string]struct{}
	jtis     map[string]time.Time
}

// NewRevocationCache creates an empty concurrency-safe RevocationCache.
func NewRevocationCache() *RevocationCache {
	return &RevocationCache{
		clients:  make(map[string]struct{}),
		families: make(map[string]struct{}),
		jtis:     make(map[string]time.Time),
	}
}

// Hydrate merges durable state.db snapshot data into the cache.
func (rc *RevocationCache) Hydrate(clients, families []string, jtis map[string]time.Time) {
	if rc == nil {
		return
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	for _, cid := range clients {
		rc.clients[cid] = struct{}{}
	}
	for _, fid := range families {
		rc.families[fid] = struct{}{}
	}
	for jti, exp := range jtis {
		rc.jtis[jti] = exp
	}
}

// Replace atomically replaces all revoked clients, refresh families, and JTIs with a fresh state.db snapshot.
func (rc *RevocationCache) Replace(clients, families []string, jtis map[string]time.Time) {
	if rc == nil {
		return
	}
	newClients := make(map[string]struct{}, len(clients))
	for _, cid := range clients {
		newClients[cid] = struct{}{}
	}
	newFamilies := make(map[string]struct{}, len(families))
	for _, fid := range families {
		newFamilies[fid] = struct{}{}
	}
	newJTIs := make(map[string]time.Time, len(jtis))
	for jti, exp := range jtis {
		newJTIs[jti] = exp
	}
	rc.mu.Lock()
	rc.clients = newClients
	rc.families = newFamilies
	rc.jtis = newJTIs
	rc.mu.Unlock()
}

// RevokeClient immediately marks cid revoked in memory.
func (rc *RevocationCache) RevokeClient(cid string) {
	if cid == "" || rc == nil {
		return
	}
	rc.mu.Lock()
	rc.clients[cid] = struct{}{}
	rc.mu.Unlock()
}

// UnrevokeClient clears cid from the in-memory revocation set when a static client is re-registered.
func (rc *RevocationCache) UnrevokeClient(cid string) {
	if cid == "" || rc == nil {
		return
	}
	rc.mu.Lock()
	delete(rc.clients, cid)
	rc.mu.Unlock()
}

// RevokeFamily immediately marks refresh-token family gid revoked in memory.
func (rc *RevocationCache) RevokeFamily(gid string) {
	if gid == "" {
		return
	}
	rc.mu.Lock()
	rc.families[gid] = struct{}{}
	rc.mu.Unlock()
}

// RevokeJTI immediately marks access token jti revoked in memory until exp.
func (rc *RevocationCache) RevokeJTI(jti string, exp time.Time) {
	if jti == "" {
		return
	}
	rc.mu.Lock()
	rc.jtis[jti] = exp
	rc.mu.Unlock()
}

// IsRevoked reports whether any of jti, gid, or cid has been revoked.
func (rc *RevocationCache) IsRevoked(now time.Time, jti, gid, cid string) bool {
	if rc == nil {
		return false
	}
	rc.mu.RLock()
	_, cidRev := rc.clients[cid]
	_, gidRev := rc.families[gid]
	exp, jtiRev := rc.jtis[jti]
	rc.mu.RUnlock()

	if cidRev || gidRev {
		return true
	}
	if jtiRev && now.Before(exp) {
		return true
	}
	return false
}

// PruneExpiredJTIs removes expired JTI entries from the in-memory map during hourly GC.
func (rc *RevocationCache) PruneExpiredJTIs(now time.Time) {
	if rc == nil {
		return
	}
	rc.mu.Lock()
	for jti, exp := range rc.jtis {
		if !now.Before(exp) {
			delete(rc.jtis, jti)
		}
	}
	rc.mu.Unlock()
}

// Ensure Signer implements crypto.PublicKey inspection indirectly; keep crypto import active for standard tooling.
var _ crypto.PublicKey
