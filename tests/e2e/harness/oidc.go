//go:build e2e

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type mockOIDCCode struct {
	nonce       string
	challenge   string
	redirectURI string
	clientID    string
}

func runMockOIDC(args []string) error {
	fs := flag.NewFlagSet("mock-oidc", flag.ContinueOnError)
	addr := fs.String("addr", "0.0.0.0:9090", "Listen address")
	issuer := fs.String("issuer", "http://mock-oidc:9090", "OIDC issuer URL")
	sub := fs.String("sub", "owner-sub-e2e", "Owner subject claim")
	email := fs.String("email", "owner@example.org", "Owner email claim")
	if err := fs.Parse(args); err != nil {
		return err
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	const kid = "e2e-oidc-rs256"
	iss := strings.TrimRight(*issuer, "/")

	var mu sync.Mutex
	codes := make(map[string]mockOIDCCode)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                iss,
			"authorization_endpoint":                iss + "/authorize",
			"token_endpoint":                        iss + "/token",
			"jwks_uri":                              iss + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"alg": "RS256",
				"use": "sig",
				"kid": kid,
				"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		buf := make([]byte, 16)
		_, _ = rand.Read(buf)
		code := hex.EncodeToString(buf)
		mu.Lock()
		codes[code] = mockOIDCCode{
			nonce:       q.Get("nonce"),
			challenge:   q.Get("code_challenge"),
			redirectURI: q.Get("redirect_uri"),
			clientID:    q.Get("client_id"),
		}
		mu.Unlock()
		u, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		rq := u.Query()
		rq.Set("code", code)
		rq.Set("state", q.Get("state"))
		u.RawQuery = rq.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.FormValue("code")
		verifier := r.FormValue("code_verifier")
		mu.Lock()
		rec, ok := codes[code]
		delete(codes, code)
		mu.Unlock()
		if !ok {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(verifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != rec.challenge {
			http.Error(w, `{"error":"invalid_grant","error_description":"pkce mismatch"}`, http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		idTok, err := signRS256JWT(priv, kid, map[string]any{
			"iss":            iss,
			"sub":            *sub,
			"aud":            rec.clientID,
			"email":          *email,
			"email_verified": true,
			"nonce":          rec.nonce,
			"iat":            now.Unix(),
			"exp":            now.Add(10 * time.Minute).Unix(),
		})
		if err != nil {
			http.Error(w, fmt.Sprintf("sign id_token: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-oidc-access-token",
			"token_type":   "Bearer",
			"expires_in":   600,
			"id_token":     idTok,
		})
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return srv.ListenAndServe()
}

func signRS256JWT(priv *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	clmJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
