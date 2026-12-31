package auth

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// RateLimitConfig configures pre-authentication global + per-IP token-bucket rate limiting
// on /oauth/* and /auth/* endpoints.
type RateLimitConfig struct {
	GlobalRPS      float64
	GlobalBurst    int
	PerIPRPS       float64
	PerIPBurst     int
	MaxTrackedIPs  int
	TrustedProxies []netip.Prefix
	Now            func() time.Time
}

type ipBucket struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// PreAuthRateLimiter enforces bounded-memory per-IP and global token-bucket limits prior to DB writes or outbound fetches.
type PreAuthRateLimiter struct {
	global         *rate.Limiter
	perIPRPS       rate.Limit
	perIPBurst     int
	maxTrackedIPs  int
	trustedProxies []netip.Prefix
	nowFn          func() time.Time

	mu      sync.Mutex
	buckets map[string]*ipBucket
}

// NewPreAuthRateLimiter constructs a PreAuthRateLimiter with safe production defaults.
func NewPreAuthRateLimiter(cfg RateLimitConfig) *PreAuthRateLimiter {
	if cfg.GlobalRPS <= 0 {
		cfg.GlobalRPS = 20
	}
	if cfg.GlobalBurst <= 0 {
		cfg.GlobalBurst = 40
	}
	if cfg.PerIPRPS <= 0 {
		cfg.PerIPRPS = 5
	}
	if cfg.PerIPBurst <= 0 {
		cfg.PerIPBurst = 15
	}
	if cfg.MaxTrackedIPs <= 0 {
		cfg.MaxTrackedIPs = 4096
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &PreAuthRateLimiter{
		global:         rate.NewLimiter(rate.Limit(cfg.GlobalRPS), cfg.GlobalBurst),
		perIPRPS:       rate.Limit(cfg.PerIPRPS),
		perIPBurst:     cfg.PerIPBurst,
		maxTrackedIPs:  cfg.MaxTrackedIPs,
		trustedProxies: cfg.TrustedProxies,
		nowFn:          nowFn,
		buckets:        make(map[string]*ipBucket),
	}
}

// Allow reports whether a pre-auth request from r should be permitted at the current instant.
func (rl *PreAuthRateLimiter) Allow(r *http.Request) bool {
	if rl == nil {
		return true
	}
	now := rl.nowFn()
	if !rl.global.AllowN(now, 1) {
		return false
	}
	ipKey := ExtractClientIP(r, rl.trustedProxies)

	rl.mu.Lock()
	b, ok := rl.buckets[ipKey]
	if !ok {
		if len(rl.buckets) >= rl.maxTrackedIPs {
			rl.evictStaleLocked(now)
		}
		b = &ipBucket{
			limiter: rate.NewLimiter(rl.perIPRPS, rl.perIPBurst),
		}
		rl.buckets[ipKey] = b
	}
	b.lastSeen = now
	rl.mu.Unlock()

	return b.limiter.AllowN(now, 1)
}

func (rl *PreAuthRateLimiter) evictStaleLocked(now time.Time) {
	cutoff := now.Add(-10 * time.Minute)
	for k, b := range rl.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(rl.buckets, k)
		}
	}
	if len(rl.buckets) < rl.maxTrackedIPs {
		return
	}
	// Hard cap fallback: evict oldest entry so map size never exceeds maxTrackedIPs.
	var oldestKey string
	var oldestTime time.Time
	for k, b := range rl.buckets {
		if oldestKey == "" || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
		}
	}
	if oldestKey != "" {
		delete(rl.buckets, oldestKey)
	}
}

// Wrap returns an http.Handler middleware returning 429 Too Many Requests when rate-limited.
func (rl *PreAuthRateLimiter) Wrap(next http.Handler) http.Handler {
	if rl == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rl.Allow(r) {
			w.Header().Set("Retry-After", "1")
			writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// GrantRateLimitConfig configures authenticated per-grant token-bucket rate limiting on /mcp and /api/v1/blobs.
type GrantRateLimitConfig struct {
	PerGrantRPS      float64
	PerGrantBurst    int
	MaxTrackedGrants int
	Now              func() time.Time
}

// GrantRateLimiter enforces bounded-memory per-grant (Principal.GrantID) token-bucket limits
// so shared NAT/platform egress IPs from distinct connectors never starve one another.
type GrantRateLimiter struct {
	perGrantRPS      rate.Limit
	perGrantBurst    int
	maxTrackedGrants int
	nowFn            func() time.Time

	mu      sync.Mutex
	buckets map[string]*ipBucket
}

// NewGrantRateLimiter constructs a GrantRateLimiter with safe production defaults.
func NewGrantRateLimiter(cfg GrantRateLimitConfig) *GrantRateLimiter {
	if cfg.PerGrantRPS <= 0 {
		cfg.PerGrantRPS = 10
	}
	if cfg.PerGrantBurst <= 0 {
		cfg.PerGrantBurst = 30
	}
	if cfg.MaxTrackedGrants <= 0 {
		cfg.MaxTrackedGrants = 4096
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &GrantRateLimiter{
		perGrantRPS:      rate.Limit(cfg.PerGrantRPS),
		perGrantBurst:    cfg.PerGrantBurst,
		maxTrackedGrants: cfg.MaxTrackedGrants,
		nowFn:            nowFn,
		buckets:          make(map[string]*ipBucket),
	}
}

// Allow reports whether an authenticated request for grantKey should be permitted at the current instant.
func (gl *GrantRateLimiter) Allow(grantKey string) bool {
	if gl == nil {
		return true
	}
	key := strings.TrimSpace(grantKey)
	if key == "" {
		return true
	}
	now := gl.nowFn()
	gl.mu.Lock()
	b, ok := gl.buckets[key]
	if !ok {
		if len(gl.buckets) >= gl.maxTrackedGrants {
			evictOldestBucket(gl.buckets, now, gl.maxTrackedGrants)
		}
		b = &ipBucket{
			limiter: rate.NewLimiter(gl.perGrantRPS, gl.perGrantBurst),
		}
		gl.buckets[key] = b
	}
	b.lastSeen = now
	gl.mu.Unlock()
	return b.limiter.AllowN(now, 1)
}

// Wrap rate-limits authenticated requests keyed by Principal.GrantID (fallback ActorID).
// Unauthenticated requests pass through so bearer middleware preserves RFC 9728 401 responses.
func (gl *GrantRateLimiter) Wrap(next http.Handler) http.Handler {
	if gl == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := PrincipalFromTokenInfo(r.Context(), nil)
		if p != nil {
			key := strings.TrimSpace(p.GrantID)
			if key == "" {
				key = strings.TrimSpace(p.ActorID)
			}
			if !gl.Allow(key) {
				w.Header().Set("Retry-After", "1")
				writeJSONError(w, http.StatusTooManyRequests, "grant rate limit exceeded")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// FailedAuthLimiter penalizes per-IP floods of invalid non-empty Authorization headers
// before bearer verification hits SQLite or JWT signature verification (M5-P1-3).
// Requests with an empty Authorization header pass through unthrottled to preserve RFC 9728 401 discovery.
type FailedAuthLimiter struct {
	perIPRPS       rate.Limit
	perIPBurst     int
	maxTrackedIPs  int
	trustedProxies []netip.Prefix
	nowFn          func() time.Time

	mu      sync.Mutex
	buckets map[string]*ipBucket
}

// NewFailedAuthLimiter constructs a FailedAuthLimiter with safe defaults (2 failed/s, burst 10).
func NewFailedAuthLimiter(cfg RateLimitConfig) *FailedAuthLimiter {
	if cfg.PerIPRPS <= 0 {
		cfg.PerIPRPS = 2
	}
	if cfg.PerIPBurst <= 0 {
		cfg.PerIPBurst = 10
	}
	if cfg.MaxTrackedIPs <= 0 {
		cfg.MaxTrackedIPs = 4096
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &FailedAuthLimiter{
		perIPRPS:       rate.Limit(cfg.PerIPRPS),
		perIPBurst:     cfg.PerIPBurst,
		maxTrackedIPs:  cfg.MaxTrackedIPs,
		trustedProxies: cfg.TrustedProxies,
		nowFn:          nowFn,
		buckets:        make(map[string]*ipBucket),
	}
}

func (fl *FailedAuthLimiter) isBlocked(ipKey string, now time.Time) bool {
	fl.mu.Lock()
	b, ok := fl.buckets[ipKey]
	if ok {
		b.lastSeen = now
	}
	fl.mu.Unlock()
	if !ok {
		return false
	}
	return b.limiter.TokensAt(now) < 1
}

// RecordFailure consumes one failure token for ipKey.
func (fl *FailedAuthLimiter) RecordFailure(ipKey string) {
	if fl == nil {
		return
	}
	now := fl.nowFn()
	fl.mu.Lock()
	b, ok := fl.buckets[ipKey]
	if !ok {
		if len(fl.buckets) >= fl.maxTrackedIPs {
			evictOldestBucket(fl.buckets, now, fl.maxTrackedIPs)
		}
		b = &ipBucket{
			limiter: rate.NewLimiter(fl.perIPRPS, fl.perIPBurst),
		}
		fl.buckets[ipKey] = b
	}
	b.lastSeen = now
	fl.mu.Unlock()
	_ = b.limiter.AllowN(now, 1)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// Wrap rejects per-IP invalid Authorization header floods with 429 before invoking next,
// while leaving empty-header requests unthrottled so RFC 9728 401 discovery always succeeds.
func (fl *FailedAuthLimiter) Wrap(next http.Handler) http.Handler {
	if fl == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(r.Header.Get("Authorization")) == "" {
			next.ServeHTTP(w, r)
			return
		}
		ipKey := ExtractClientIP(r, fl.trustedProxies)
		if fl.isBlocked(ipKey, fl.nowFn()) {
			w.Header().Set("Retry-After", "1")
			writeJSONError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.status == http.StatusUnauthorized {
			fl.RecordFailure(ipKey)
		}
	})
}

func evictOldestBucket(buckets map[string]*ipBucket, now time.Time, maxTracked int) {
	cutoff := now.Add(-10 * time.Minute)
	for k, b := range buckets {
		if b.lastSeen.Before(cutoff) {
			delete(buckets, k)
		}
	}
	if len(buckets) < maxTracked {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	for k, b := range buckets {
		if oldestKey == "" || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
		}
	}
	if oldestKey != "" {
		delete(buckets, oldestKey)
	}
}

// ExtractClientIP resolves the caller's source IP, trusting X-Forwarded-For / X-Real-IP strictly
// when r.RemoteAddr belongs to trustedProxies (preventing XFF header spoofing by untrusted clients).
func ExtractClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	remoteHost := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteHost = h
	}
	remoteAddr, err := netip.ParseAddr(strings.TrimSpace(remoteHost))
	if err != nil {
		return remoteHost
	}
	remoteAddr = remoteAddr.Unmap()

	if len(trustedProxies) > 0 && addrInPrefixes(remoteAddr, trustedProxies) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			// Walk right-to-left and return the first hop not inside trustedProxies.
			for i := len(parts) - 1; i >= 0; i-- {
				if candidate, perr := netip.ParseAddr(strings.TrimSpace(parts[i])); perr == nil {
					candidate = candidate.Unmap()
					if !addrInPrefixes(candidate, trustedProxies) {
						return candidate.String()
					}
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if candidate, perr := netip.ParseAddr(xri); perr == nil {
				return candidate.Unmap().String()
			}
		}
	}
	return remoteAddr.String()
}

// NormalizePrefix converts IPv4-mapped IPv6 prefixes (e.g. ::ffff:127.0.0.1/128) into canonical 32-bit IPv4 prefixes.
func NormalizePrefix(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return p
	}
	if p.Addr().Is4In6() {
		pa := p.Addr().Unmap()
		bits := 0
		if p.Bits() > 96 {
			bits = p.Bits() - 96
		}
		return netip.PrefixFrom(pa, bits).Masked()
	}
	return p.Masked()
}

func addrInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, raw := range prefixes {
		p := NormalizePrefix(raw)
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
