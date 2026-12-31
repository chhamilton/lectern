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
