package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
)

// NewMultiVerifier dispatches lectern_pat_* tokens to patVerifier and OAuth 2.1 JWT access tokens to jwtVerifier.
func NewMultiVerifier(patVerifier, jwtVerifier Verifier) Verifier {
	return &multiVerifier{pat: patVerifier, jwt: jwtVerifier}
}

type multiVerifier struct {
	pat Verifier
	jwt Verifier
}

func (m *multiVerifier) VerifyBearer(ctx context.Context, rawToken string) (*Principal, time.Time, error) {
	if strings.HasPrefix(rawToken, "lectern_pat_") {
		if m.pat == nil {
			return nil, time.Time{}, ErrUnauthorized
		}
		return m.pat.VerifyBearer(ctx, rawToken)
	}
	if m.jwt == nil {
		return nil, time.Time{}, ErrUnauthorized
	}
	return m.jwt.VerifyBearer(ctx, rawToken)
}

const extraPrincipalKey = "principal"
const extraJobSessionKey = "job_session"

// CanonicalOrigin extracts lowercase scheme://host from a URL or origin string.
func CanonicalOrigin(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		return strings.ToLower(u.Scheme + "://" + u.Host)
	}
	return strings.ToLower(s)
}

// OriginGuard validates HTTP Origin headers on Streamable HTTP MCP and API routes.
// Empty Origin headers (non-browser CLI and server-to-server MCP clients) are permitted;
// non-empty Origin headers must match an entry in allowedOrigins.
func OriginGuard(allowedOrigins []string, next http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		if norm := CanonicalOrigin(o); norm != "" {
			allowed[norm] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			norm := CanonicalOrigin(origin)
			if _, ok := allowed[norm]; !ok {
				writeJSONError(w, http.StatusForbidden, "origin not allowed")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ParseAllowlistPrefixes parses a list of IP literals or CIDR ranges into netip.Prefixes.
// If raw is empty, it defaults to loopback (127.0.0.0/8 and ::1/128).
func ParseAllowlistPrefixes(raw []string) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("::1/128"),
		}, nil
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
			}
			out = append(out, NormalizePrefix(pfx))
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid IP %q: %w", s, err)
			}
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("worker IP allowlist resolved to 0 prefixes")
	}
	return out, nil
}

func remoteAddrAllowed(remoteAddr string, prefixes []netip.Prefix) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addrInPrefixes(addr, prefixes)
}

// WorkerControlGuard authenticates /internal/jobs/* requests via source IP allowlist
// AND constant-time comparison against workerSecret.
func WorkerControlGuard(workerSecret string, allowedPrefixes []netip.Prefix, next http.Handler) http.Handler {
	secretBytes := []byte(workerSecret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !remoteAddrAllowed(r.RemoteAddr, allowedPrefixes) {
			writeJSONError(w, http.StatusForbidden, "source IP not in worker allowlist")
			return
		}
		tok, ok := extractBearerHeader(r)
		if !ok || len(secretBytes) == 0 || subtle.ConstantTimeCompare([]byte(tok), secretBytes) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "invalid worker secret")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// WorkerSourceIPGuard enforces the worker source IP allowlist on /worker/mcp before bearer auth.
func WorkerSourceIPGuard(allowedPrefixes []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !remoteAddrAllowed(r.RemoteAddr, allowedPrefixes) {
			writeJSONError(w, http.StatusForbidden, "source IP not in worker allowlist")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// BearerHTTPGuard authenticates standard HTTP endpoints (such as POST /api/v1/blobs)
// using Verifier, enforcing requiredScope and emitting RFC 9728 WWW-Authenticate on 401.
func BearerHTTPGuard(verifier Verifier, resourceMetadataURL, requiredScope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := extractBearerHeader(r)
		if !ok {
			setWWWAuth(w, resourceMetadataURL)
			writeJSONError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		principal, exp, err := verifier.VerifyBearer(r.Context(), tok)
		if err != nil || principal == nil {
			setWWWAuth(w, resourceMetadataURL)
			writeJSONError(w, http.StatusUnauthorized, "invalid or expired bearer token")
			return
		}
		_ = exp
		if requiredScope != "" && !principal.HasScope(requiredScope) {
			writeJSONError(w, http.StatusForbidden, "insufficient scope: requires "+requiredScope)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
	})
}

// NewMCPBearerMiddleware wraps an MCP HTTP handler with go-sdk's RFC 9728 RequireBearerToken
// middleware backed by Verifier, storing *Principal inside TokenInfo.Extra["principal"].
func NewMCPBearerMiddleware(verifier Verifier, resourceMetadataURL string) func(http.Handler) http.Handler {
	sdkVerifier := func(ctx context.Context, token string, _ *http.Request) (*mcpauth.TokenInfo, error) {
		p, exp, err := verifier.VerifyBearer(ctx, token)
		if err != nil || p == nil {
			return nil, fmt.Errorf("%w: %v", mcpauth.ErrInvalidToken, err)
		}
		scopes := p.Scopes
		if p.HasScope(ScopeAdmin) {
			scopes = ValidScopes
		}
		return &mcpauth.TokenInfo{
			Scopes:     scopes,
			Expiration: exp,
			UserID:     p.GrantID,
			Extra: map[string]any{
				extraPrincipalKey: p,
			},
		}, nil
	}
	return mcpauth.RequireBearerToken(sdkVerifier, &mcpauth.RequireBearerTokenOptions{
		ResourceMetadataURL:    resourceMetadataURL,
		AllowMissingExpiration: true,
	})
}

// PrincipalFromTokenInfo extracts the verified Principal from an MCP SDK TokenInfo or context.
func PrincipalFromTokenInfo(ctx context.Context, ti *mcpauth.TokenInfo) *Principal {
	if p := extraFromTokenInfo[*Principal](ctx, ti, extraPrincipalKey); p != nil {
		return p
	}
	return PrincipalFromContext(ctx)
}

// NewWorkerMCPMiddleware authenticates /worker/mcp requests using ephemeral lectern_job_* tokens.
func NewWorkerMCPMiddleware(sessions *JobSessionStore) func(http.Handler) http.Handler {
	sdkVerifier := func(_ context.Context, token string, _ *http.Request) (*mcpauth.TokenInfo, error) {
		sess, err := sessions.Verify(token)
		if err != nil || sess == nil {
			return nil, fmt.Errorf("%w: invalid or expired job token", mcpauth.ErrInvalidToken)
		}
		return &mcpauth.TokenInfo{
			Scopes:     []string{"worker:" + sess.Role},
			Expiration: sess.Deadline,
			UserID:     "job:" + sess.JobID,
			Extra: map[string]any{
				extraJobSessionKey: sess,
			},
		}, nil
	}
	return mcpauth.RequireBearerToken(sdkVerifier, &mcpauth.RequireBearerTokenOptions{
		AllowMissingExpiration: false,
	})
}

// JobSessionFromTokenInfo extracts the active *JobSession from an MCP SDK TokenInfo or context.
func JobSessionFromTokenInfo(ctx context.Context, ti *mcpauth.TokenInfo) *JobSession {
	return extraFromTokenInfo[*JobSession](ctx, ti, extraJobSessionKey)
}

// NewBearerTransport wraps base (or http.DefaultTransport when nil) so every outbound HTTP request
// clones its headers and carries Authorization: Bearer <token>.
func NewBearerTransport(base http.RoundTripper, token string) http.RoundTripper {
	return &bearerTransport{base: base, token: token}
}

type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (b *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+b.token)
	base := b.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

func extraFromTokenInfo[T any](ctx context.Context, ti *mcpauth.TokenInfo, key string) T {
	for _, candidate := range []*mcpauth.TokenInfo{ti, mcpauth.TokenInfoFromContext(ctx)} {
		if candidate != nil && candidate.Extra != nil {
			if val, ok := candidate.Extra[key].(T); ok {
				return val
			}
		}
	}
	var zero T
	return zero
}

func extractBearerHeader(r *http.Request) (string, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 8 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(hdr[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func setWWWAuth(w http.ResponseWriter, resourceMetadataURL string) {
	if resourceMetadataURL != "" {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata=%q`, resourceMetadataURL))
	} else {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
