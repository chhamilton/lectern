package oauth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/chhamilton/lectern/internal/state"
)

// MaxCIMDBodyBytes caps fetched Client ID Metadata Documents at 64 KiB.
const MaxCIMDBodyBytes = 64 << 10

var (
	// IANA IPv4 Special-Purpose Address Registry non-global prefixes.
	nonGlobalV4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this host on this network" (0.0.0.1 routes to lo on Linux)
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 Shared Address Space (CGNAT / Tailscale)
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF Protocol Assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 Reserved Class E (includes 255.255.255.255 broadcast)
	}

	// IANA IPv6 Special-Purpose Address Registry non-global / transition prefixes.
	nonGlobalV6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 SIIT IPv4-translated
		netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 IPv4-IPv6 Translation (Well-Known NAT64)
		netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 Local-Use IPv4/IPv6 Translation
		netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
		netip.MustParsePrefix("2001::/23"),       // RFC 2928 IETF Protocol Assignments (includes 2001::/32 Teredo)
		netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 Documentation
		netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
		netip.MustParsePrefix("5f00::/16"),       // RFC 9602 SRv6 SIDs
	}
)

// IsPublicUnicastIP reports whether addr is a globally routable public unicast IP,
// rejecting loopback, 0.0.0.0/8, RFC1918 private, CGNAT/Tailscale (100.64.0.0/10),
// link-local (169.254.0.0/16 & fe80::/10), IPv6 ULA (fc00::/7), NAT64/6to4/Teredo/documentation/reserved
// special-purpose prefixes, multicast, unspecified, broadcast, and IPv4-mapped non-global addresses.
func IsPublicUnicastIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	if addr.Is4() {
		for _, p := range nonGlobalV4Prefixes {
			if p.Contains(addr) {
				return false
			}
		}
		return true
	}
	for _, p := range nonGlobalV6Prefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// NewSSRFSafeCIMDClient builds an HTTPS-only HTTP client for fetching Client ID Metadata Documents:
//   - Rejects ALL HTTP redirects (`CheckRedirect` returns error immediately)
//   - Disables environment proxy overrides (`Proxy: nil`)
//   - Inspects the post-DNS-resolution destination IP in `net.Dialer.Control` before TCP connect,
//     aborting any connection targeting a non-public-unicast IP (defeating DNS rebinding & internal SSRF).
func NewSSRFSafeCIMDClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{
		Timeout: 4 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("CIMD dial invalid address %q: %w", address, err)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("CIMD dial non-IP destination %q: %w", host, err)
			}
			if !IsPublicUnicastIP(ip) {
				return fmt.Errorf("CIMD SSRF guard blocked non-public IP %s (%s)", ip, network)
			}
			return nil
		},
	}
	tr := &http.Transport{
		Proxy:           nil,
		DialContext:     dialer.DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("CIMD HTTP redirects are forbidden")
		},
	}
}

// IsCIMDClientID reports whether clientID looks like an HTTPS URL-based Client ID Metadata Document identifier.
func IsCIMDClientID(clientID string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(clientID)), "https://")
}

// ValidateCIMDURL enforces draft-ietf-oauth-client-id-metadata-document URL syntax and allowlist matching.
func ValidateCIMDURL(rawURL string, allowPatterns []string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || trimmed != rawURL {
		return nil, errors.New("CIMD client_id must not contain leading/trailing whitespace")
	}
	u, err := url.Parse(trimmed)
	if err != nil || !u.IsAbs() {
		return nil, errors.New("invalid CIMD client_id URL")
	}
	if u.Scheme != "https" {
		return nil, errors.New("CIMD client_id URL must use lowercase https:// scheme")
	}
	if u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return nil, errors.New("CIMD client_id URL must not contain userinfo, query, or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, errors.New("CIMD client_id URL missing host")
	}
	if ip, err := netip.ParseAddr(host); err == nil && !IsPublicUnicastIP(ip) {
		return nil, fmt.Errorf("CIMD client_id IP literal %s is not a public unicast address", ip)
	}
	if u.Path == "" || u.Path == "/" {
		return nil, errors.New("CIMD client_id URL requires a non-root path")
	}
	// Reject path dot-segments (/./ or /../).
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return nil, errors.New("CIMD client_id URL must not contain dot path segments")
		}
	}
	if path.Clean(u.Path) != u.Path && path.Clean(u.Path)+"/" != u.Path {
		return nil, errors.New("CIMD client_id URL path is not canonical")
	}
	if !matchCIMDAllowlist(trimmed, host, u.Path, allowPatterns) {
		return nil, fmt.Errorf("CIMD client_id %q is not permitted by configured CIMD allowlist", trimmed)
	}
	return u, nil
}

func matchCIMDAllowlist(fullURL, host, urlPath string, patterns []string) bool {
	for _, rawPat := range patterns {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			continue
		}
		if pat == "*" {
			return true
		}
		pu, err := url.Parse(pat)
		if err != nil || strings.ToLower(pu.Scheme) != "https" || pu.Host == "" {
			continue
		}
		patHost := strings.ToLower(pu.Hostname())
		if pu.Port() != "" {
			// If pattern pins an explicit port, compare full host:port on fullURL.
			uFull, _ := url.Parse(fullURL)
			if uFull == nil || !strings.EqualFold(uFull.Host, pu.Host) {
				continue
			}
		} else if strings.HasPrefix(patHost, "*.") {
			suffix := patHost[1:] // ".openai.com"
			if !strings.HasSuffix(host, suffix) || len(host) <= len(suffix) {
				continue
			}
		} else if host != patHost {
			continue
		}

		patPath := pu.Path
		if patPath == "" || patPath == "/*" {
			return true
		}
		if strings.HasSuffix(patPath, "*") {
			prefix := strings.TrimSuffix(patPath, "*")
			if strings.HasPrefix(urlPath, prefix) {
				return true
			}
		} else if urlPath == patPath {
			return true
		}
	}
	return false
}

// CIMDDocument represents the parsed JSON metadata returned by a CIMD HTTPS endpoint.
type CIMDDocument struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
}

// FetchCIMDDocument fetches and validates a 64 KiB-capped Client ID Metadata Document over HTTPS.
func FetchCIMDDocument(ctx context.Context, client *http.Client, clientIDURL string, allowPatterns []string) (*CIMDDocument, string, error) {
	if _, err := ValidateCIMDURL(clientIDURL, allowPatterns); err != nil {
		return nil, "", err
	}
	if client == nil {
		client = NewSSRFSafeCIMDClient(5 * time.Second)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientIDURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetch CIMD metadata: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("CIMD endpoint returned HTTP %d (expected 200 OK without redirects)", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxCIMDBodyBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read CIMD body: %w", err)
	}
	if len(body) > MaxCIMDBodyBytes {
		return nil, "", fmt.Errorf("CIMD metadata exceeds %d byte limit", MaxCIMDBodyBytes)
	}

	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(body, &rawObj); err != nil {
		return nil, "", errors.New("CIMD response is not valid JSON")
	}
	if _, hasSecret := rawObj["client_secret"]; hasSecret {
		return nil, "", errors.New("CIMD metadata must not contain client_secret")
	}

	var doc CIMDDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, "", errors.New("malformed CIMD metadata fields")
	}
	// Exact string match invariant required by draft-ietf-oauth-client-id-metadata-document.
	if doc.ClientID != clientIDURL {
		return nil, "", fmt.Errorf("CIMD client_id mismatch: document has %q, fetched %q", doc.ClientID, clientIDURL)
	}
	authMethod := strings.TrimSpace(doc.TokenEndpointAuthMethod)
	if authMethod != "" && authMethod != "none" {
		return nil, "", fmt.Errorf("CIMD token_endpoint_auth_method %q is unsupported (expected \"none\")", authMethod)
	}
	if len(doc.RedirectURIs) == 0 {
		return nil, "", errors.New("CIMD metadata requires at least one redirect_uri")
	}
	for _, ru := range doc.RedirectURIs {
		if err := state.ValidateOAuthRedirectURI(ru); err != nil {
			return nil, "", fmt.Errorf("CIMD redirect_uri invalid: %w", err)
		}
	}
	return &doc, string(body), nil
}
