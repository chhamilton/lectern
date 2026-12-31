package public

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/state"
)

var absHostPathRe = regexp.MustCompile(`(?:^|[\s"'(:=])(/(?:tmp|var|srv|data|home|etc|usr|opt|root|private)/[^\s"'):]+)`)

// matchPendingJobs queries lightweight PendingJobSummary rows via idx_jobs_status
// without reading or unmarshaling multi-megabyte payload_json columns.
func matchPendingJobs(ctx context.Context, stateDB *state.DB, query, targetPath string) ([]PendingChange, error) {
	active, err := stateDB.ListActivePendingSummaries(ctx)
	if err != nil {
		return nil, err
	}
	tokens := index.SanitizeFTSTokens(query)
	var out []PendingChange
	for _, j := range active {
		if targetPath != "" {
			if !slices.Contains(j.TargetPaths, targetPath) {
				continue
			}
		} else if len(tokens) > 0 {
			hay := strings.ToLower(j.Summary + " " + strings.Join(j.TargetPaths, " "))
			matched := false
			for _, tok := range tokens {
				if strings.Contains(hay, tok) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, PendingChange{
			ChangeID:    j.ID,
			JobType:     j.JobType,
			Phase:       j.Phase,
			Status:      j.Status,
			TargetPaths: j.TargetPaths,
			Summary:     j.Summary,
			CreatedAt:   j.CreatedAt,
		})
	}
	return out, nil
}

func sanitizePublicError(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "harness failed") || strings.Contains(lower, "(stderr:") {
		return "worker execution failed"
	}
	if strings.Contains(lower, "git push") || strings.Contains(lower, "git fetch") {
		return "transient remote git synchronization failure"
	}
	s = absHostPathRe.ReplaceAllStringFunc(s, func(match string) string {
		prefix := match[:len(match)-len(strings.TrimLeft(match, " \t\"'(:="))]
		return prefix + "[redacted-path]"
	})
	if idx := strings.Index(s, "\n"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

func sanitizePublicActor(actor string) string {
	switch {
	case actor == "server" || actor == "lease-reaper" || actor == "startup-recovery" || actor == "github-poller":
		return "system"
	case strings.HasPrefix(actor, "pat:") || strings.HasPrefix(actor, "oauth:") || strings.HasPrefix(actor, "session:"):
		return "submitter"
	default:
		return "worker"
	}
}

func sanitizePublicEvents(events []state.JobEvent) []state.JobEvent {
	if len(events) == 0 {
		return nil
	}
	out := make([]state.JobEvent, 0, len(events))
	for _, ev := range events {
		cleanDetail := "{}"
		trimmed := strings.TrimSpace(ev.Detail)
		if strings.HasPrefix(trimmed, "[") && json.Valid([]byte(trimmed)) {
			// Tier 1 Diagnostics array in retry_t1 events (canonical relative paths & rule IDs only).
			var diags []markdown.Diagnostic
			if err := json.Unmarshal([]byte(trimmed), &diags); err == nil {
				for i := range diags {
					diags[i].Message = sanitizePublicError(diags[i].Message)
				}
				if b, merr := json.Marshal(diags); merr == nil {
					cleanDetail = string(b)
				}
			}
		} else if strings.HasPrefix(trimmed, "{") {
			var obj map[string]any
			if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
				safe := make(map[string]any, len(obj))
				for _, k := range []string{"job_type", "review_tier", "result_commit", "new_base_commit", "reason", "max_pr_revisions"} {
					if v, ok := obj[k]; ok {
						if vs, isStr := v.(string); isStr {
							safe[k] = sanitizePublicError(vs)
						} else {
							safe[k] = v
						}
					}
				}
				if errVal, ok := obj["error"].(string); ok && errVal != "" {
					safe["error"] = sanitizePublicError(errVal)
				}
				if b, merr := json.Marshal(safe); merr == nil {
					cleanDetail = string(b)
				}
			}
		}
		out = append(out, state.JobEvent{
			ID:        ev.ID,
			JobID:     ev.JobID,
			EventType: ev.EventType,
			Actor:     sanitizePublicActor(ev.Actor),
			Detail:    cleanDetail,
			CreatedAt: ev.CreatedAt,
		})
	}
	return out
}
