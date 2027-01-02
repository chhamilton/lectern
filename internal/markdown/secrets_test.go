package markdown

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chhamilton/lectern/internal/schema"
)

func TestScanSecretsTruePositivesAndZeroEntropyRedaction(t *testing.T) {
	// Construct synthetic secrets dynamically so workspace leak scanners stay clean.
	cases := []struct {
		name      string
		rawSecret string
		line      string
		wantLabel string
	}{
		{
			name:      "pem private key header",
			rawSecret: "-----BEGIN " + "PRIVATE KEY-----",
			line:      "-----BEGIN " + "PRIVATE KEY-----",
			wantLabel: "private_key_block",
		},
		{
			name:      "pem rsa private key header",
			rawSecret: "-----BEGIN RSA " + "PRIVATE KEY-----",
			line:      "-----BEGIN RSA " + "PRIVATE KEY-----",
			wantLabel: "private_key_block",
		},
		{
			name:      "age secret key",
			rawSecret: "AGE-SECRET-KEY-1" + strings.Repeat("QPZRY9X8", 7) + "GF",
			line:      "key: AGE-SECRET-KEY-1" + strings.Repeat("QPZRY9X8", 7) + "GF",
			wantLabel: "age_secret_key",
		},
		{
			name:      "lectern pat",
			rawSecret: "lectern_pat_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			line:      "token: lectern_pat_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			wantLabel: "lectern_pat_***",
		},
		{
			name:      "lectern job token",
			rawSecret: "lectern_job_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			line:      "token: lectern_job_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			wantLabel: "lectern_job_***",
		},
		{
			name:      "github classic token",
			rawSecret: "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234",
			line:      "GITHUB_TOKEN=ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234",
			wantLabel: "github_token_***",
		},
		{
			name:      "github fine grained pat",
			rawSecret: "github_pat_" + "11ABCDEFG01234567890_abcdefghijklmnopqrstuvwxyz",
			line:      "export T=github_pat_" + "11ABCDEFG01234567890_abcdefghijklmnopqrstuvwxyz",
			wantLabel: "github_pat_***",
		},
		{
			name:      "anthropic key",
			rawSecret: "sk-ant-" + "api03-Ab3dEf7hIj9kLm2nOp4qRs6t",
			line:      "ANTHROPIC_KEY=sk-ant-" + "api03-Ab3dEf7hIj9kLm2nOp4qRs6t",
			wantLabel: "sk-ant-***",
		},
		{
			name:      "openai project key",
			rawSecret: "sk-proj-" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			line:      "OPENAI_KEY=sk-proj-" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			wantLabel: "sk-proj-***",
		},
		{
			name:      "stripe live key",
			rawSecret: "sk_live_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			line:      "STRIPE=sk_live_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			wantLabel: "stripe_key_***",
		},
		{
			name:      "google api key",
			rawSecret: "AIza" + "SyAb3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1",
			line:      "k=AIza" + "SyAb3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1",
			wantLabel: "google_api_key",
		},
		{
			name:      "google oauth secret",
			rawSecret: "GOCSPX-" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			line:      "client_secret: GOCSPX-" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			wantLabel: "google_oauth_secret",
		},
		{
			name:      "tailscale key",
			rawSecret: "tskey" + "-auth-" + "kAb3dEf7hIj9kLm2nOp4q",
			line:      "TS_AUTHKEY=tskey" + "-auth-" + "kAb3dEf7hIj9kLm2nOp4q",
			wantLabel: "tailscale_key",
		},
		{
			name:      "aws access key id",
			rawSecret: "AKIA" + "Q7V9M2K4P8R6T3W5",
			line:      "aws: AKIA" + "Q7V9M2K4P8R6T3W5",
			wantLabel: "aws_access_key_id",
		},
		{
			name:      "slack token",
			rawSecret: "xoxb-" + "1234567890-9876543210-AbCdEf",
			line:      "SLACK=xoxb-" + "1234567890-9876543210-AbCdEf",
			wantLabel: "slack_token",
		},
		{
			name:      "cloudflare token",
			rawSecret: "cfat_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			line:      "CF=cfat_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w",
			wantLabel: "cloudflare_token",
		},
		{
			name:      "huggingface token",
			rawSecret: "hf_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234",
			line:      "HF=hf_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234",
			wantLabel: "huggingface_token",
		},
		{
			name:      "npm token",
			rawSecret: "npm_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234",
			line:      "NPM=npm_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234",
			wantLabel: "npm_token",
		},
		{
			name:      "pypi token",
			rawSecret: "pypi-" + "AgEIcHlwaS5vcmcCJDM4NDIyZGY0LTg5YjctNDJmZS",
			line:      "PYPI=pypi-" + "AgEIcHlwaS5vcmcCJDM4NDIyZGY0LTg5YjctNDJmZS",
			wantLabel: "pypi_token",
		},
		{
			name:      "signed jwt",
			rawSecret: "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJ1c2VyLTEyMzQ1NiJ9" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36P",
			line:      "jwt: eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJ1c2VyLTEyMzQ1NiJ9" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36P",
			wantLabel: "signed_jwt",
		},
		{
			name:      "uri basic auth",
			rawSecret: "SuperSecretPass99",
			line:      "https://admin:" + "SuperSecretPass99" + "@registry.internal/v2",
			wantLabel: "uri_basic_auth",
		},
		{
			name:      "bearer header",
			rawSecret: "opaque-value-9f8e7d6c5b4a3210",
			line:      "Authorization: Bearer " + "opaque-value-9f8e7d6c5b4a3210",
			wantLabel: "bearer_token",
		},
		{
			name:      "secret assignment",
			rawSecret: "myVal9f8e7d6c5b4a3210",
			line:      `worker_secret = "` + "myVal9f8e7d6c5b4a3210" + `"`,
			wantLabel: "secret_assignment",
		},
		{
			name:      "prefixed env worker secret",
			rawSecret: "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
			line:      "LECTERN_WORKER_SECRET=" + "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
			wantLabel: "secret_assignment",
		},
		{
			name:      "prefixed env postgres password",
			rawSecret: "pgPass9f8e7d6c5b4a3210",
			line:      "POSTGRES_PASSWORD=" + "pgPass9f8e7d6c5b4a3210",
			wantLabel: "secret_assignment",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diags := ScanSecrets("wiki/concepts/note.md", []byte("intro\n"+tc.line+"\noutro\n"))
			if len(diags) == 0 {
				t.Fatalf("expected T1-SECRET diagnostic for %s", tc.name)
			}
			d := diags[0]
			if d.RuleID != "T1-SECRET" || d.Severity != SeverityError {
				t.Fatalf("unexpected diagnostic header: %+v", d)
			}
			if !strings.Contains(d.Message, "line 2:") || !strings.Contains(d.Message, tc.wantLabel) || !strings.Contains(d.Message, "[REDACTED]") {
				t.Fatalf("unexpected diagnostic message: %q (want line 2, %q, [REDACTED])", d.Message, tc.wantLabel)
			}
			// Zero-entropy guarantee: never echo raw secret text (or trailing 10 chars) in diagnostics.
			if strings.Contains(d.Message, tc.rawSecret) {
				t.Fatalf("diagnostic leaked full secret: %q", d.Message)
			}
			if len(tc.rawSecret) >= 12 && strings.Contains(d.Message, tc.rawSecret[len(tc.rawSecret)-10:]) {
				t.Fatalf("diagnostic leaked secret suffix: %q", d.Message)
			}
		})
	}
}

func TestScanSecretsFalsePositivesAndEmpty(t *testing.T) {
	if diags := ScanSecrets("x.md", nil); len(diags) != 0 {
		t.Fatalf("expected nil diagnostics for empty input, got %+v", diags)
	}
	clean := strings.Join([]string{
		"# Runbook Notes",
		"",
		"Authorization: Bearer <token>",
		"Authorization: Bearer $PAT",
		"Authorization: Bearer ${API_TOKEN}",
		"Authorization: Bearer {{.Token}}",
		"api_key: REPLACE_ME",
		"client_secret: CHANGEME_VALUE",
		"worker_secret: REDACTED_SECRET_VALUE",
		"aws_key: AKIAIOSFODNN7EXAMPLE",
		"password: YOUR_DB_PASSWORD_HERE",
		"access_token: xxxxxxxxxxxxxxxx",
		"refresh_token: ****************",
		"oauth_signing_key: /data/config/oauth_signing_key.pem",
		"client_secret: GOOGLE_OIDC_CLIENT_SECRET",
		"LECTERN_WORKER_SECRET=<32_BYTE_HEX_SECRET>",
		"LECTERN_OIDC_CLIENT_SECRET=CHANGE_ME_GOOGLE_OIDC_CLIENT_SECRET",
		"tls_key: /certs/privkey.pem",
		"blob_sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"file_sha256: fedcba9876543210fedcba9876543210fedcba9876543210",
		"https://<user>:<pass>@example.com/repo.git",
		"https://admin:REPLACE_ME@example.com/repo.git",
		"short_key: abcdef123",
		"",
	}, "\n")
	if diags := ScanSecrets("wiki/concepts/runbook.md", []byte(clean)); len(diags) != 0 {
		t.Fatalf("expected 0 false-positive diagnostics, got %+v", diags)
	}
}

func TestValidateRepoSecretsAndIgnorePaths(t *testing.T) {
	repo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repo, "raw", "2026", "12"), 0o755)
	_ = os.MkdirAll(filepath.Join(repo, "wiki", "concepts"), 0o755)

	tok := "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234"
	rawContent := "---\ntitle: \"Raw Secret\"\nsubmitted_by: \"owner\"\ningested_at: \"2026-12-31T00:00:00Z\"\ntrust_level: \"owner_trusted\"\n---\n\n" + tok + "\n"
	rawRel := "raw/2026/12/secret-note.md"
	_ = os.WriteFile(filepath.Join(repo, filepath.FromSlash(rawRel)), []byte(rawContent), 0o644)

	wikiRel := "wiki/concepts/secret-page.md"
	// Intentionally unparseable frontmatter to verify ScanSecrets runs BEFORE ParseWikiPage.
	_ = os.WriteFile(filepath.Join(repo, filepath.FromSlash(wikiRel)), []byte("broken yaml\n"+tok+"\n"), 0o644)

	diags, err := ValidateRepo(repo, "", schema.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	var rawHit, wikiHit bool
	for _, d := range diags {
		if d.RuleID == "T1-SECRET" && d.Path == rawRel {
			rawHit = true
		}
		if d.RuleID == "T1-SECRET" && d.Path == wikiRel {
			wikiHit = true
		}
	}
	if !rawHit || !wikiHit {
		t.Fatalf("expected T1-SECRET on both raw and wiki files, got %+v", diags)
	}

	pol := schema.DefaultPolicy()
	pol.SecretIgnorePaths = []string{rawRel, wikiRel}
	diagsIgnored, err := ValidateRepo(repo, "", pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range diagsIgnored {
		if d.RuleID == "T1-SECRET" {
			t.Fatalf("expected secret_ignore_paths to suppress T1-SECRET, got %+v", d)
		}
	}
}

func TestR10_P0_1_SecretBypassVectors(t *testing.T) {
	cases := []struct {
		name      string
		rawSecret string
		line      string
	}{
		// 1. $-prefixed hashes & passwords.
		{"bcrypt hash", "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", `password = "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"`},
		{"sha512 crypt hash", "$6$saltsalt$abcdefghijklmnop1234567890", `password = "$6$saltsalt$abcdefghijklmnop1234567890"`},
		{"argon2id hash", "$argon2id$v=19$m=65536,t=3,p=4$abcdef$1234567890abcdef", `password = "$argon2id$v=19$m=65536,t=3,p=4$abcdef$1234567890abcdef"`},
		{"dollar prefixed password", "$uperS3cretP@ssw0rd2026", `password = "$uperS3cretP@ssw0rd2026"`},
		// 2. Trailing '>' and XML/HTML tags.
		{"trailing angle bracket", "RealLiveProdSecret99>", `password = RealLiveProdSecret99>`},
		{"closing xml tag after key", "RealLiveProdSecret99", `password: RealLiveProdSecret99</password>`},
		{"xml password element", "RealLiveProdSecret99", `<password>RealLiveProdSecret99</password>`},
		// 3. Quoted passphrases and #/,/; characters.
		{"quoted passphrase", "correct horse battery staple", `password = "correct horse battery staple"`},
		{"single quoted hash", "ab#cd1234567890ef", `password = 'ab#cd1234567890ef'`},
		{"quoted semicolon comma", "ab;cd,1234567890ef", `api_key = "ab;cd,1234567890ef"`},
		// 4. CamelCase keys, homelab/Lectern names, Slack/Discord webhook URLs.
		{"json camel dbPassword", "RealLiveProdPass99", `"dbPassword": "RealLiveProdPass99"`},
		{"camel adminPassword", "RealLiveAdminPass99", `adminPassword = RealLiveAdminPass99`},
		{"camel wifiPassword", "RealLiveWifiPass99", `wifiPassword: RealLiveWifiPass99`},
		{"json camel oidcClientSecret", "RealLiveOidcSecret99", `"oidcClientSecret": "RealLiveOidcSecret99"`},
		{"TS_AUTHKEY", "RealLiveAuthKeyValue99", `TS_AUTHKEY=RealLiveAuthKeyValue99`},
		{"LECTERN_COOKIE_KEY", "RealLiveCookieKeyValue99", `LECTERN_COOKIE_KEY=RealLiveCookieKeyValue99`},
		{"signing_key", "RealLiveSigningKeyValue99", `signing_key: RealLiveSigningKeyValue99`},
		{"LECTERN_GIT_TOKEN", "RealLiveGitTokenValue99", `LECTERN_GIT_TOKEN=RealLiveGitTokenValue99`},
		{"plex_token", "RealLivePlexTokenValue99", `plex_token = RealLivePlexTokenValue99`},
		{"cloudflare_token", "RealLiveCfTokenValue99", `cloudflare_token = RealLiveCfTokenValue99`},
		{"preshared_key", "RealLivePresharedKey99", `preshared_key = RealLivePresharedKey99`},
		{"wpa_psk", "RealLiveWpaPskValue99", `wpa_psk = RealLiveWpaPskValue99`},
		{"slack webhook url", "T01234567/B89ABCDEF/AbCdEfGhIjKlMnOpQrStUvWx", "https://hooks.slack.com/services/" + "T01234567/B89ABCDEF/AbCdEfGhIjKlMnOpQrStUvWx"},
		{"discord webhook url", "123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "https://discord.com/api/webhooks/" + "123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"},
		// 5. URI basic-auth username suppression & structured tokens with dummy/xxxxxx.
		{"uri dummy user", "RealLiveProdPass99", "https://dummy-svc:RealLiveProdPass99@db.internal"},
		{"uri example user", "RealLiveProdPass99", "https://example-bot:RealLiveProdPass99@api.host"},
		{"gh token with xxxxxx", "AbCdEfxxxxxx1234567890abcdef123456", "ghp_" + "AbCdEfxxxxxx1234567890abcdef123456"},
		{"anthropic token with dummy", "api03-dummyRealToken1234567890abcd", "sk-ant-" + "api03-dummyRealToken1234567890abcd"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diags := ScanSecrets("wiki/concepts/note.md", []byte(tc.line+"\n"))
			if len(diags) == 0 {
				t.Fatalf("R10-P0-1 bypass: expected T1-SECRET for %s (%q)", tc.name, tc.line)
			}
			d := diags[0]
			if d.RuleID != "T1-SECRET" || !strings.Contains(d.Message, "[REDACTED]") {
				t.Fatalf("unexpected diagnostic: %+v", d)
			}
			if strings.Contains(d.Message, tc.rawSecret) {
				t.Fatalf("diagnostic echoed raw secret: %q", d.Message)
			}
		})
	}

	// Legitimate placeholders must remain clean (0 diagnostics).
	clean := strings.Join([]string{
		"Authorization: Bearer $PAT",
		"Authorization: Bearer ${API_TOKEN}",
		"Authorization: Bearer <token>",
		"LECTERN_WORKER_SECRET=<32_BYTE_HEX_SECRET>",
		"<password>${DB_PASSWORD}</password>",
		"<password>CHANGE_ME_SECRET_VALUE</password>",
		"aws_key: AKIAIOSFODNN7EXAMPLE",
		"TS_AUTHKEY=" + "tskey" + "-auth-" + "k1234567890123456_REPLACE_ME",
		"https://admin:$DB_PASS@db.internal",
		"",
	}, "\n")
	if diags := ScanSecrets("wiki/concepts/clean.md", []byte(clean)); len(diags) != 0 {
		t.Fatalf("expected 0 false positives on placeholders, got %+v", diags)
	}
}

func TestR10_P1_1_ValidateRepoScansReferencedTextualBlob(t *testing.T) {
	repo := t.TempDir()
	blobsRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repo, "raw", "2026", "12"), 0o755)

	tok := "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234"
	blobBytes := []byte(`{"api_token":"` + tok + `"}`)
	sum := sha256.Sum256(blobBytes)
	hashHex := hex.EncodeToString(sum[:])
	blobFile := filepath.Join(blobsRoot, "sha256", hashHex[:2], hashHex[2:4], hashHex)
	_ = os.MkdirAll(filepath.Dir(blobFile), 0o755)
	_ = os.WriteFile(blobFile, blobBytes, 0o444)

	rawRel := "raw/2026/12/note.md"
	rawContent := "---\ntitle: \"JSON Attachment\"\nsubmitted_by: \"owner\"\ningested_at: \"2026-12-31T00:00:00Z\"\ntrust_level: \"owner_trusted\"\nblob_sha256: \"" + hashHex + "\"\nblob_mime: \"application/json\"\n---\n\nClean summary.\n"
	_ = os.WriteFile(filepath.Join(repo, filepath.FromSlash(rawRel)), []byte(rawContent), 0o644)

	diags, err := ValidateRepo(repo, blobsRoot, schema.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range diags {
		if d.RuleID == "T1-SECRET" && d.Path == rawRel {
			found = true
			if strings.Contains(d.Message, tok) {
				t.Fatalf("Gate 3 blob diagnostic leaked secret: %q", d.Message)
			}
		}
	}
	if !found {
		t.Fatalf("R10-P1-1: expected T1-SECRET for referenced JSON blob on %s, got %+v", rawRel, diags)
	}

	pol := schema.DefaultPolicy()
	pol.SecretIgnorePaths = []string{rawRel}
	diagsIgnored, err := ValidateRepo(repo, blobsRoot, pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range diagsIgnored {
		if d.RuleID == "T1-SECRET" {
			t.Fatalf("expected secret_ignore_paths to suppress referenced blob T1-SECRET, got %+v", d)
		}
	}
}

func encodeUTF16Test(s string, bigEndian bool) []byte {
	var out []byte
	if bigEndian {
		out = append(out, 0xFE, 0xFF)
	} else {
		out = append(out, 0xFF, 0xFE)
	}
	for _, r := range s {
		if r <= 0xFFFF {
			u := uint16(r)
			if bigEndian {
				out = append(out, byte(u>>8), byte(u))
			} else {
				out = append(out, byte(u), byte(u>>8))
			}
		} else {
			r -= 0x10000
			hi := uint16(0xD800 + (r >> 10))
			lo := uint16(0xDC00 + (r & 0x3FF))
			if bigEndian {
				out = append(out, byte(hi>>8), byte(hi), byte(lo>>8), byte(lo))
			} else {
				out = append(out, byte(hi), byte(hi>>8), byte(lo), byte(lo>>8))
			}
		}
	}
	return out
}

func TestR11P13_UTF16AndNULTextualBlobScanning(t *testing.T) {
	dir := t.TempDir()
	tok := "sk-proj-" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w"
	secretText := "OPENAI_API_KEY=" + tok + "\n"

	for _, tc := range []struct {
		name string
		data []byte
		mime string
	}{
		{"utf16le_text_plain", encodeUTF16Test(secretText, false), "text/plain"},
		{"utf16be_text_plain", encodeUTF16Test(secretText, true), "text/plain"},
		{"utf16le_spoofed_pdf", encodeUTF16Test(secretText, false), "application/pdf"},
		{"utf16be_spoofed_pdf", encodeUTF16Test(secretText, true), "application/pdf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".bin")
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			diags, err := ScanTextualBlobFile(tc.name, p, tc.mime, 1<<20)
			if err != nil {
				t.Fatalf("ScanTextualBlobFile error: %v", err)
			}
			if !HasErrors(diags) || diags[0].RuleID != "T1-SECRET" {
				t.Fatalf("R11-P1-3: expected T1-SECRET for %s, got %+v", tc.name, diags)
			}
			if strings.Contains(diags[0].Message, tok) {
				t.Fatalf("diagnostic leaked secret value: %q", diags[0].Message)
			}
		})
	}

	// Clean UTF-16LE/BE including surrogate pair passes cleanly.
	for _, be := range []bool{false, true} {
		p := filepath.Join(dir, "clean-utf16.txt")
		if err := os.WriteFile(p, encodeUTF16Test("Clean note \U0001F600\n", be), 0o600); err != nil {
			t.Fatal(err)
		}
		if diags, err := ScanTextualBlobFile("clean", p, "text/plain", 1<<20); err != nil || len(diags) != 0 {
			t.Fatalf("expected clean UTF-16 (be=%v) to pass, got diags=%+v err=%v", be, diags, err)
		}
	}

	// Invalid textual blobs MUST fail closed with non-nil error.
	var bomlessNUL []byte
	for i := 0; i < len(secretText); i++ {
		bomlessNUL = append(bomlessNUL, secretText[i], 0x00)
	}
	for _, tc := range []struct {
		name string
		data []byte
		mime string
	}{
		{"bomless_nul_text", bomlessNUL, "text/plain"},
		{"odd_utf16le", []byte{0xFF, 0xFE, 'a'}, "text/plain"},
		{"utf32le_bom", []byte{0xFF, 0xFE, 0x00, 0x00, 'a', 0x00, 0x00, 0x00}, "text/plain"},
		{"invalid_utf8_text", []byte{0x80, 0xFF, 'a', 'b'}, "text/plain"},
		{"invalid_utf8_json", []byte{'{', 0xFF, '}'}, "application/json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".bin")
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := ScanTextualBlobFile(tc.name, p, tc.mime, 1<<20); err == nil {
				t.Fatalf("R11-P1-3: expected error for invalid textual blob %s", tc.name)
			}
		})
	}
}
