package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

// Standard Lectern authorization scopes.
const (
	ScopeRead    = "wiki:read"
	ScopePropose = "wiki:propose"
	ScopeIngest  = "wiki:ingest"
	ScopeAdmin   = "wiki:admin"
)

// Trust levels for actors and content provenance.
const (
	TrustOwnerTrusted      = "owner_trusted"
	TrustExternalUntrusted = "external_untrusted"
)

// ValidScopes lists all assignable PAT/OAuth scopes.
var ValidScopes = []string{ScopeRead, ScopePropose, ScopeIngest, ScopeAdmin}

// ErrUnauthorized signals missing, malformed, expired, or revoked credentials.
var ErrUnauthorized = errors.New("unauthorized")

// ErrForbidden signals valid credentials lacking required scope, role, or network ACL.
var ErrForbidden = errors.New("forbidden")

// Principal is the immutable authenticated identity resolved before any handler executes.
type Principal struct {
	ActorID    string   `json:"actor_id"`
	Provider   string   `json:"provider"`
	AuthMethod string   `json:"auth_method"` // "session" | "oauth2" | "pat" | "worker_token"
	TrustLevel string   `json:"trust_level"` // "owner_trusted" | "external_untrusted"
	Scopes     []string `json:"scopes"`
	GrantID    string   `json:"grant_id"`
}

// HasScope reports whether p holds wantScope (wiki:admin implies all scopes).
func (p *Principal) HasScope(wantScope string) bool {
	if p == nil {
		return false
	}
	return slices.Contains(p.Scopes, wantScope) || slices.Contains(p.Scopes, ScopeAdmin)
}

// IsValidScope reports whether s is a recognized Lectern scope.
func IsValidScope(s string) bool {
	return slices.Contains(ValidScopes, s)
}

// IsValidTrustLevel reports whether t is a recognized trust level.
func IsValidTrustLevel(t string) bool {
	return t == TrustOwnerTrusted || t == TrustExternalUntrusted
}

// MinTrust returns "owner_trusted" if and only if at least one level is provided and
// every level equals "owner_trusted"; any empty or unknown level clamps to "external_untrusted".
func MinTrust(levels ...string) string {
	if len(levels) == 0 {
		return TrustExternalUntrusted
	}
	for _, lvl := range levels {
		if lvl != TrustOwnerTrusted {
			return TrustExternalUntrusted
		}
	}
	return TrustOwnerTrusted
}

// ComputeEffectiveSourceTrust computes content provenance:
//
//	effective_trust = min(principalTrust, payloadSourceTrust, sourceRefTrusts...)
//
// Any non-empty sourceURI or selfAuthored=false defaults payloadSourceTrust to external_untrusted.
func ComputeEffectiveSourceTrust(principalTrust, sourceURI string, selfAuthored bool, sourceRefTrusts ...string) string {
	payloadTrust := TrustExternalUntrusted
	if selfAuthored && strings.TrimSpace(sourceURI) == "" {
		payloadTrust = TrustOwnerTrusted
	}
	all := make([]string, 0, 2+len(sourceRefTrusts))
	all = append(all, principalTrust, payloadTrust)
	all = append(all, sourceRefTrusts...)
	return MinTrust(all...)
}

// Verifier validates a raw bearer token (e.g. PAT or embedded OAuth 2.1 JWT) and returns
// its resolved Principal plus optional token expiration (zero time = non-expiring token).
type Verifier interface {
	VerifyBearer(ctx context.Context, rawToken string) (*Principal, time.Time, error)
}

type principalCtxKey struct{}

// WithPrincipal attaches an authenticated Principal to ctx.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx, or nil if absent.
func PrincipalFromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalCtxKey{}).(*Principal)
	return p
}
