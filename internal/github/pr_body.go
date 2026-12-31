package github

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/workerapi"
)

var (
	atMentionRe         = regexp.MustCompile(`(^|[\s(])@([A-Za-z0-9_-]+)`)
	externalImgSyntaxRe = regexp.MustCompile(`!\[[^\]]*\]\([^)]*\)`)
)

// PRBodyInput provides structured metadata rendered into a Tier C GitHub Pull Request description.
type PRBodyInput struct {
	ChangeID             string
	JobType              string
	SubmittedBy          string
	Provider             string
	AuthMethod           string
	EffectiveTrust       string
	EscalationReason     string
	RevisionCount        int
	PagesModified        int
	ExistingWikiModified int
	LinesAdded           int
	LinesDeleted         int
	MaxDeletionRatio     float64
	ModifiedPaths        []string
	DeletedPaths         []string
	RawSources           []string
	ReviewerSummary      string
	ReviewerFindings     []workerapi.ReviewerFinding
	T1Diagnostics        []markdown.Diagnostic
}

// FormatTierCPRBody renders a structured, sanitized Tier C PR description with provenance,
// diff metrics, cited raw/ sources, and Tier B findings (neutralizing @mentions, raw HTML, and image beacons).
func FormatTierCPRBody(in PRBodyInput) string {
	var b strings.Builder
	b.WriteString("## Lectern Tier C Human Review\n\n")
	b.WriteString("| Field | Value |\n")
	b.WriteString("| :--- | :--- |\n")
	fmt.Fprintf(&b, "| **Change ID** | `%s` |\n", sanitizeCodeSpan(in.ChangeID))
	fmt.Fprintf(&b, "| **Job Type** | `%s` |\n", sanitizeCodeSpan(in.JobType))
	fmt.Fprintf(&b, "| **Submitted By** | `%s` |\n", sanitizeCodeSpan(in.SubmittedBy))
	fmt.Fprintf(&b, "| **Provider** | `%s` |\n", sanitizeCodeSpan(in.Provider))
	fmt.Fprintf(&b, "| **Auth Method** | `%s` |\n", sanitizeCodeSpan(in.AuthMethod))
	fmt.Fprintf(&b, "| **Effective Trust** | `%s` |\n", sanitizeCodeSpan(in.EffectiveTrust))
	if in.RevisionCount > 0 {
		fmt.Fprintf(&b, "| **PR Revisions** | `%d` |\n", in.RevisionCount)
	}
	fmt.Fprintf(&b, "| **Escalation Reason** | %s |\n\n", sanitizeTableCellProse(in.EscalationReason))

	b.WriteString("### Diff Metrics\n\n")
	fmt.Fprintf(&b, "- **Pages Modified:** `%d` (`%d` existing)\n", in.PagesModified, in.ExistingWikiModified)
	fmt.Fprintf(&b, "- **Line Delta:** `+%d / -%d` (max deletion ratio: `%.2f`)\n", in.LinesAdded, in.LinesDeleted, in.MaxDeletionRatio)
	if len(in.ModifiedPaths) > 0 {
		b.WriteString("- **Modified Paths:** ")
		b.WriteString(joinCodeSpans(in.ModifiedPaths))
		b.WriteString("\n")
	}
	if len(in.DeletedPaths) > 0 {
		b.WriteString("- **Deleted Paths:** ")
		b.WriteString(joinCodeSpans(in.DeletedPaths))
		b.WriteString("\n")
	}
	if len(in.RawSources) > 0 {
		b.WriteString("- **Raw Sources:** ")
		b.WriteString(joinCodeSpans(in.RawSources))
		b.WriteString("\n")
	}
	b.WriteString("\n")

	if strings.TrimSpace(in.ReviewerSummary) != "" || len(in.ReviewerFindings) > 0 {
		b.WriteString("### Tier B Adversarial Review Findings\n\n")
		if strings.TrimSpace(in.ReviewerSummary) != "" {
			fmt.Fprintf(&b, "%s\n\n", SanitizeUntrustedPRProse(in.ReviewerSummary))
		}
		for _, f := range in.ReviewerFindings {
			fmt.Fprintf(&b, "- **[%s]** `%s`: %s\n",
				sanitizeCodeSpan(strings.ToUpper(f.Severity)),
				sanitizeCodeSpan(f.Path),
				SanitizeUntrustedPRProse(f.Issue))
		}
		b.WriteString("\n")
	}

	if len(in.T1Diagnostics) > 0 {
		b.WriteString("### Unresolved Tier 1 Diagnostics\n\n")
		for _, d := range in.T1Diagnostics {
			fmt.Fprintf(&b, "- **[%s / %s]** `%s`: %s\n",
				sanitizeCodeSpan(string(d.Severity)),
				sanitizeCodeSpan(d.RuleID),
				sanitizeCodeSpan(d.Path),
				SanitizeUntrustedPRProse(d.Message))
		}
		b.WriteString("\n")
	}

	return b.String()
}

// SanitizePRTitle strips newlines and ASCII control characters from a PR title and bounds its length.
func SanitizePRTitle(s string) string {
	s = stripControlChars(s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// SanitizeUntrustedPRProse neutralizes all raw HTML tags (`<`/`>`), inline and reference Markdown image syntax (`![`),
// and unbalanced backticks before wrapping `@mentions` in balanced code spans.
func SanitizeUntrustedPRProse(s string) string {
	s = stripControlChars(s)
	// Replace pre-existing backticks first so untrusted text can never close our `@mention` code span.
	s = strings.ReplaceAll(s, "`", "'")
	// Disable all raw HTML tags (<Img>, <picture>, <source>, <svg>, etc.) regardless of casing.
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	// Strip standard Markdown image embeds completely and neutralize any remaining inline/reference `![` syntax.
	s = externalImgSyntaxRe.ReplaceAllString(s, "[external-image-stripped]")
	s = strings.ReplaceAll(s, "![", `\[`)
	s = atMentionRe.ReplaceAllString(s, "$1`@$2`")
	s = strings.TrimSpace(s)
	if len(s) > 600 {
		// Ensure truncation never splits inside a newly inserted `@mention` backtick pair.
		s = s[:600]
		if strings.Count(s, "`")%2 != 0 {
			s += "`"
		}
		s += "..."
	}
	return s
}

func sanitizeTableCellProse(s string) string {
	clean := SanitizeUntrustedPRProse(s)
	return strings.ReplaceAll(clean, "|", `\|`)
}

func stripControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func sanitizeCodeSpan(s string) string {
	s = stripControlChars(s)
	s = strings.ReplaceAll(s, "`", "")
	s = strings.ReplaceAll(s, "|", "/")
	return strings.TrimSpace(s)
}

func joinCodeSpans(items []string) string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		if c := sanitizeCodeSpan(it); c != "" {
			out = append(out, "`"+c+"`")
		}
	}
	return strings.Join(out, ", ")
}
