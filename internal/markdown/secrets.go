package markdown

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type secretRule struct {
	label       string
	re          *regexp.Regexp
	genericRule bool
	valGroups   []int // capture groups holding the secret value (empty = full match group 0)
}

type byteSpan struct {
	start int
	end   int
}

func (s byteSpan) overlaps(other byteSpan) bool {
	return s.start < other.end && other.start < s.end
}

const secretKeyNames = `(?:api[_-]?key|client[_-]?secret|secret[_-]?key|private[_-]?key|auth[_-]?key|cookie[_-]?(?:key|secret)|signing[_-]?key|preshared[_-]?key|wpa[_-]?psk|auth[_-]?token|access[_-]?token|refresh[_-]?token|worker[_-]?secret|(?:git|github|gitlab|plex|ha|hass|cloudflare|discord|telegram|bot|session|encryption|master)[_-]?token|password|passwd)`

var (
	// High-confidence structured rules (Families 1, 2, and 3).
	structuredSecretRules = []secretRule{
		// Family 1: Private key blocks & Age identities.
		{label: "private_key_block", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
		{label: "age_secret_key", re: regexp.MustCompile(`AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}`)},

		// Family 2: Structured provider, platform tokens & webhook capability URLs.
		{label: "lectern_pat_***", re: regexp.MustCompile(`lectern_pat_[A-Za-z0-9_-]{24,}`)},
		{label: "lectern_job_***", re: regexp.MustCompile(`lectern_job_[A-Za-z0-9_-]{24,}`)},
		{label: "github_token_***", re: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`)},
		{label: "github_pat_***", re: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`)},
		{label: "sk-ant-***", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
		{label: "sk-proj-***", re: regexp.MustCompile(`\bsk-proj-[A-Za-z0-9_-]{20,}\b`)},
		{label: "stripe_key_***", re: regexp.MustCompile(`\bsk[_-](?:live|test)_[A-Za-z0-9]{20,}\b`)},
		{label: "google_api_key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{label: "google_oauth_secret", re: regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_-]{24,}\b`)},
		{label: "tailscale_key", re: regexp.MustCompile(`\btskey-(?:auth|api|client)-[A-Za-z0-9_-]{16,}\b`)},
		{label: "aws_access_key_id", re: regexp.MustCompile(`\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b`)},
		{label: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{20,}\b`)},
		{label: "slack_webhook_url", re: regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}`)},
		{label: "discord_webhook_url", re: regexp.MustCompile(`https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{16,}/[A-Za-z0-9_-]{32,}`)},
		{label: "cloudflare_token", re: regexp.MustCompile(`\bcfat_[A-Za-z0-9_-]{24,}\b`)},
		{label: "huggingface_token", re: regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`)},
		{label: "npm_token", re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}\b`)},
		{label: "pypi_token", re: regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{40,}\b`)},
		{label: "signed_jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{16,}\.eyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`)},

		// Family 3: URI basic-auth credentials (inspect password group 3 only — never username).
		{
			label:       "uri_basic_auth",
			re:          regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*)://([^/\s:@<>{}$]+):([^/\s@<>{}]{4,})@`),
			genericRule: true,
			valGroups:   []int{3},
		},
	}

	// Family 4: Explicit Bearer headers, secret key-value assignments (camelCase & quoted), and XML secret elements (length >= 16).
	genericSecretRules = []secretRule{
		{
			label:       "bearer_token",
			re:          regexp.MustCompile("(?i)\\bAuthorization\\s*:\\s*Bearer\\s+([^\\s\"'`,;]+)"),
			genericRule: true,
			valGroups:   []int{1},
		},
		{
			label:       "secret_assignment",
			re:          regexp.MustCompile("(?i)[A-Za-z0-9_-]*?" + secretKeyNames + "[\"'`]?\\s*[:=]\\s*(?:\"([^\"\\r\\n]+)\"|'([^'\\r\\n]+)'|`([^`\\r\\n]+)`|([^\\s\"'`,;#]+))"),
			genericRule: true,
			valGroups:   []int{1, 2, 3, 4},
		},
		{
			label:       "xml_secret_element",
			re:          regexp.MustCompile(`(?i)<[A-Za-z0-9_.-]*` + secretKeyNames + `(?:\s[^>]*)?>([^<\r\n]+)</`),
			genericRule: true,
			valGroups:   []int{1},
		},
	}

	repeatedMaskRe        = regexp.MustCompile(`(?:x{6,}|X{6,}|\*{6,}|\.{6,}|•{6,})`)
	upperSnakeEnvVarRe    = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)
	shellVarPlaceholderRe = regexp.MustCompile(`^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$`)
	ignoredFileExts       = []string{".pem", ".key", ".crt", ".pub", ".env", ".yaml", ".yml", ".json", ".txt", ".md"}
	placeholderSubstrs    = []string{
		"replace_me", "replace-me", "changeme", "change_me", "change-me",
		"redacted", "example", "placeholder", "dummy",
		"your_", "your-", "insert_", "sample_token", "test_secret",
	}
	knownDocSecretConstants = map[string]struct{}{
		"AKIAIOSFODNN7EXAMPLE":                     {},
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": {},
	}
	structuredPlaceholderSuffixes = []string{
		"_replace_me", "-replace_me", "_replace-me", "-replace-me",
		"_change_me", "-change_me", "_changeme", "-changeme",
		"_example", "-example", "_placeholder", "-placeholder",
		"_redacted", "-redacted",
	}
)

// IsTextualMIME reports whether raw Content-Type media type denotes UTF-8/textual content
// that must be scanned by T1-SECRET.
func IsTextualMIME(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(s)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.Split(s, ";")[0]))
	} else {
		mt = strings.ToLower(strings.TrimSpace(mt))
	}
	return strings.HasPrefix(mt, "text/") ||
		mt == "application/json" ||
		mt == "application/xml" ||
		strings.HasSuffix(mt, "+json") ||
		strings.HasSuffix(mt, "+xml")
}

// IsTextualBlob reports whether a blob should undergo T1-SECRET scanning based on either its
// declared MIME type or http.DetectContentType sniffing of its leading bytes.
func IsTextualBlob(declaredMIME string, head []byte) bool {
	if IsTextualMIME(declaredMIME) {
		return true
	}
	if len(head) == 0 {
		return false
	}
	return IsTextualMIME(http.DetectContentType(head))
}

// ErrInvalidTextualBlob indicates a declared textual blob contains invalid UTF-8/UTF-16 encoding or unexpected NUL bytes.
var ErrInvalidTextualBlob = errors.New("textual blob must be valid NUL-free UTF-8 or valid UTF-16 text")

// NormalizeTextualBlobForScan decodes valid UTF-16BE/LE BOM payloads to UTF-8 and rejects
// invalid UTF-8, odd-length UTF-16, UTF-32 BOM, unpaired surrogates, or NUL-padded textual uploads
// so secret regexes cannot be bypassed with interleaved NUL bytes.
func NormalizeTextualBlobForScan(declaredMIME string, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	// Reject UTF-32LE BOM (shares the 0xFF 0xFE prefix with UTF-16LE).
	if len(data) >= 4 && data[0] == 0xFF && data[1] == 0xFE && data[2] == 0x00 && data[3] == 0x00 {
		return nil, ErrInvalidTextualBlob
	}
	isUTF16LE := len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE
	isUTF16BE := len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF
	if isUTF16LE || isUTF16BE {
		payload := data[2:]
		if len(payload)%2 != 0 {
			return nil, ErrInvalidTextualBlob
		}
		u16 := make([]uint16, len(payload)/2)
		for i := range u16 {
			var code uint16
			if isUTF16BE {
				code = binary.BigEndian.Uint16(payload[i*2 : i*2+2])
			} else {
				code = binary.LittleEndian.Uint16(payload[i*2 : i*2+2])
			}
			if code == 0 {
				return nil, ErrInvalidTextualBlob
			}
			u16[i] = code
		}
		// Reject unpaired UTF-16 surrogates.
		for i := 0; i < len(u16); i++ {
			c := u16[i]
			if c >= 0xD800 && c <= 0xDBFF {
				if i+1 >= len(u16) || u16[i+1] < 0xDC00 || u16[i+1] > 0xDFFF {
					return nil, ErrInvalidTextualBlob
				}
				i++
			} else if c >= 0xDC00 && c <= 0xDFFF {
				return nil, ErrInvalidTextualBlob
			}
		}
		runes := utf16.Decode(u16)
		return []byte(string(runes)), nil
	}

	// Strip optional UTF-8 BOM.
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		data = data[3:]
	}
	if utf8.Valid(data) && bytes.IndexByte(data, 0) < 0 {
		return data, nil
	}
	if IsTextualMIME(declaredMIME) {
		return nil, ErrInvalidTextualBlob
	}
	// For non-textual MIME types that sniffed as textual in the head (polyglot),
	// strip NUL bytes before scanning so zero-padding after byte 512 cannot hide secrets.
	return bytes.ReplaceAll(data, []byte{0}, nil), nil
}

// ScanTextualBlobFile safely opens a regular non-symlink file, checks whether declaredMIME
// or its leading 512 bytes are textual, normalizes UTF-16/validates UTF-8, and runs ScanSecrets across up to maxBytes.
func ScanTextualBlobFile(relPath, absPath, declaredMIME string, maxBytes int64) ([]Diagnostic, error) {
	lfi, err := os.Lstat(absPath)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("blob %s must be a regular non-symlink file", relPath)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return nil, fmt.Errorf("blob %s changed or is not a regular file", relPath)
	}
	var head [512]byte
	n, rerr := f.Read(head[:])
	if rerr != nil && rerr != io.EOF {
		return nil, rerr
	}
	if !IsTextualBlob(declaredMIME, head[:n]) {
		return nil, nil
	}
	data := make([]byte, n)
	copy(data, head[:n])
	if rerr != io.EOF {
		rem := maxBytes - int64(n)
		if rem < 0 {
			return nil, fmt.Errorf("textual blob %s exceeds %d byte scan limit", relPath, maxBytes)
		}
		rest, err := io.ReadAll(io.LimitReader(f, rem+1))
		if err != nil {
			return nil, err
		}
		if int64(n)+int64(len(rest)) > maxBytes {
			return nil, fmt.Errorf("textual blob %s exceeds %d byte scan limit", relPath, maxBytes)
		}
		data = append(data, rest...)
	}
	normalized, nerr := NormalizeTextualBlobForScan(declaredMIME, data)
	if nerr != nil {
		return nil, nerr
	}
	return ScanSecrets(relPath, normalized), nil
}

// ScanSecrets deterministically scans data for potential live credentials and returns
// T1-SECRET error diagnostics containing zero entropy from matched secret values.
func ScanSecrets(relPath string, data []byte) []Diagnostic {
	if len(data) == 0 {
		return nil
	}
	var diags []Diagnostic
	lines := strings.Split(string(data), "\n")
	for i, rawLine := range lines {
		lineNum := i + 1
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" {
			continue
		}

		var claimed []byteSpan
		for _, rule := range structuredSecretRules {
			matches := rule.re.FindAllStringSubmatchIndex(line, -1)
			for _, idx := range matches {
				val, vStart, vEnd := firstMatchedGroup(line, idx, rule.valGroups)
				if isSecretPlaceholder(val, rule.genericRule) {
					continue
				}
				claimed = append(claimed, byteSpan{start: vStart, end: vEnd})
				diags = append(diags, Diagnostic{
					RuleID:   "T1-SECRET",
					Path:     relPath,
					Severity: SeverityError,
					Message:  fmt.Sprintf("line %d: potential secret detected (%s [REDACTED])", lineNum, rule.label),
				})
			}
		}

		for _, rule := range genericSecretRules {
			matches := rule.re.FindAllStringSubmatchIndex(line, -1)
			for _, idx := range matches {
				val, vStart, vEnd := firstMatchedGroup(line, idx, rule.valGroups)
				if len(val) < 16 || isSecretPlaceholder(val, true) {
					continue
				}
				span := byteSpan{start: vStart, end: vEnd}
				dup := false
				for _, prev := range claimed {
					if span.overlaps(prev) {
						dup = true
						break
					}
				}
				if dup {
					continue
				}
				claimed = append(claimed, span)
				diags = append(diags, Diagnostic{
					RuleID:   "T1-SECRET",
					Path:     relPath,
					Severity: SeverityError,
					Message:  fmt.Sprintf("line %d: potential secret detected (%s [REDACTED])", lineNum, rule.label),
				})
			}
		}
	}
	return diags
}

func firstMatchedGroup(line string, idx []int, groups []int) (string, int, int) {
	for _, g := range groups {
		p := g * 2
		if p+1 < len(idx) && idx[p] >= 0 {
			return line[idx[p]:idx[p+1]], idx[p], idx[p+1]
		}
	}
	return line[idx[0]:idx[1]], idx[0], idx[1]
}

func isSecretPlaceholder(val string, genericRule bool) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	if (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) ||
		shellVarPlaceholderRe.MatchString(trimmed) ||
		(strings.HasPrefix(trimmed, "{{") && strings.HasSuffix(trimmed, "}}")) ||
		(strings.HasPrefix(trimmed, "%") && strings.HasSuffix(trimmed, "%")) {
		return true
	}
	lower := strings.ToLower(trimmed)
	if !genericRule {
		if _, ok := knownDocSecretConstants[trimmed]; ok {
			return true
		}
		for _, suffix := range structuredPlaceholderSuffixes {
			if strings.HasSuffix(lower, suffix) {
				return true
			}
		}
		return false
	}

	for _, sub := range placeholderSubstrs {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	if repeatedMaskRe.MatchString(trimmed) {
		return true
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./") ||
		strings.HasPrefix(trimmed, "../") || strings.HasPrefix(trimmed, "~/") {
		return true
	}
	for _, ext := range ignoredFileExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	if strings.Contains(trimmed, "_") && upperSnakeEnvVarRe.MatchString(trimmed) {
		return true
	}
	return false
}
