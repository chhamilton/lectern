package worker

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/server"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type mcpTokenTransport struct {
	base  http.RoundTripper
	token string
}

func (m *mcpTokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c := req.Clone(req.Context())
	c.Header.Set("Authorization", "Bearer "+m.token)
	return m.base.RoundTrip(c)
}

type inProcRetryT1Executor struct {
	caPath string
	turns  int
}

func (e *inProcRetryT1Executor) ExecuteTurn(ctx context.Context, in TurnInput) (*TurnOutput, error) {
	e.turns++
	tlsClient, err := NewTLSClient(e.caPath)
	if err != nil {
		return nil, err
	}
	authedClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &mcpTokenTransport{base: tlsClient.Transport, token: in.EphemeralToken},
	}
	cl := mcp.NewClient(&mcp.Implementation{Name: "test-worker-agent", Version: "1.0"}, nil)
	sess, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             in.WorkerMCPURL,
		HTTPClient:           authedClient,
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	// Inspect job to learn server-materialized raw_path.
	jobRes, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "worktree_get_job", Arguments: map[string]any{}})
	if err != nil {
		return nil, err
	}
	rawJSON, _ := json.Marshal(jobRes.StructuredContent)
	var jobInfo struct {
		Payload struct {
			RawPath string `json:"raw_path"`
		} `json:"payload"`
	}
	_ = json.Unmarshal(rawJSON, &jobInfo)

	if in.AttemptTurn == 0 {
		// Sleep briefly so the 15ms background heartbeat goroutine fires at least once during turn 0.
		time.Sleep(35 * time.Millisecond)
		// Turn 0: intentionally write a page with a skipped heading level (H1 -> H4) to trigger retry_t1!
		hdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
			Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../" + jobInfo.Payload.RawPath},
			Status: "active", Summary: "Compiled notes.", Tags: []string{"notes"}, Title: "Owner Notes", Type: "concept", Updated: "2026-12-30",
		})
		_, err = sess.CallTool(ctx, &mcp.CallToolParams{
			Name: "worktree_write_file",
			Arguments: map[string]any{
				"path":    "wiki/concepts/owner-notes.md",
				"content": string(hdr) + "# Owner Notes\n\n#### Skipped Heading\n\nBody text.\n",
			},
		})
		if err != nil {
			return nil, err
		}
		return &TurnOutput{Summary: "turn 0 with T1 error", WorkerModel: "test-model"}, nil
	}

	// Turn 1 (in-place retry_t1): verify diagnostics arrived and repair in-place using worktree_edit_file!
	if len(in.RetryDiagnostics) == 0 || in.RetryDiagnostics[0].RuleID != "T1-HEADING" {
		return nil, os.ErrInvalid
	}
	_, err = sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "worktree_edit_file",
		Arguments: map[string]any{
			"path":     "wiki/concepts/owner-notes.md",
			"old_text": "#### Skipped Heading",
			"new_text": "## Fixed Heading",
		},
	})
	if err != nil {
		return nil, err
	}
	return &TurnOutput{Summary: "compile owner notes", WorkerModel: "test-model"}, nil
}

func TestCommandExecutorSandboxIsolationAndRunnerRetryT1Loop(t *testing.T) {
	ctx := context.Background()

	// 1. Verify CommandExecutor isolates HOME, scrubs ambient env vars, exposes explicit PassthroughEnv, and wipes sandbox on exit.
	t.Setenv("AMBIENT_HOST_SECRET", "must-not-leak")
	t.Setenv("ALLOWED_API_KEY", "key-123")
	hostHome := os.Getenv("HOME")

	ce := &CommandExecutor{
		Command: `
			if [ "$HOME" = "` + hostHome + `" ]; then echo "HOME leaked" >&2; exit 1; fi
			if [ -n "$AMBIENT_HOST_SECRET" ]; then echo "ambient secret leaked" >&2; exit 1; fi
			if [ "$ALLOWED_API_KEY" != "key-123" ]; then echo "missing allowed key" >&2; exit 1; fi
			if [ ! -f "$LECTERN_MCP_CONFIG" ] || [ ! -f "$LECTERN_PROMPT_FILE" ]; then echo "missing sandbox files" >&2; exit 1; fi
			printf '{"summary":"sandbox ok","home":"%s"}' "$HOME" > "$LECTERN_OUTPUT_JSON"
		`,
		WorkerModel:    "sandbox-test",
		PassthroughEnv: []string{"ALLOWED_API_KEY"},
	}
	out, err := ce.ExecuteTurn(ctx, TurnInput{
		JobID:          "job-sandbox-1",
		JobType:        state.JobTypeIngestSource,
		Phase:          state.PhaseCompile,
		Role:           auth.RoleCompiler,
		WorkerMCPURL:   "https://127.0.0.1:8081/worker/mcp",
		EphemeralToken: "lectern_job_test",
	})
	if err != nil || out.Summary != "sandbox ok" {
		t.Fatalf("CommandExecutor failed: out=%+v err=%v", out, err)
	}
	var parsed struct {
		Home string `json:"home"`
	}
	_ = json.Unmarshal(out.AgentOutput, &parsed)
	if _, serr := os.Stat(filepath.Dir(parsed.Home)); !os.IsNotExist(serr) {
		t.Fatalf("expected sandbox directory %s wiped after turn, statErr=%v", filepath.Dir(parsed.Home), serr)
	}

	// 2. End-to-end Runner + TLS :8081 server loop exercising in-place retry_t1 repair -> Tier A commit!
	pubAddr := freePort(t)
	wrkAddr := freePort(t)
	inst, err := server.New(ctx, server.Config{
		DataDir:             t.TempDir(),
		PublicAddr:          pubAddr,
		WorkerAddr:          wrkAddr,
		PublicBaseURL:       "http://" + pubAddr,
		WorkerSecret:        "sec-xyz",
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	srvCtx, cancelSrv := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- inst.Serve(srvCtx) }()
	defer func() {
		cancelSrv()
		<-done
	}()

	for i := 0; i < 50; i++ {
		if resp, err := http.Get("http://" + pubAddr + "/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	execMock := &inProcRetryT1Executor{caPath: inst.Config.TLSCertPath}
	// NewRunner validation error branches.
	if _, err := NewRunner(RunnerConfig{}); err == nil {
		t.Fatal("expected error without server URL")
	}
	if _, err := NewRunner(RunnerConfig{ServerBaseURL: "https://" + wrkAddr}); err == nil {
		t.Fatal("expected error without secret")
	}
	if _, err := NewRunner(RunnerConfig{ServerBaseURL: "https://" + wrkAddr, WorkerSecret: "s"}); err == nil {
		t.Fatal("expected error without executor")
	}
	if _, err := NewTLSClient(filepath.Join(t.TempDir(), "missing.crt")); err == nil {
		t.Fatal("expected error with missing CA file")
	}
	// buildTurnPrompt with RetryDiagnostics.
	promptWithDiags := buildTurnPrompt(TurnInput{
		JobID: "j1", JobType: "ingest_source", Phase: "compile", Role: "compiler", AttemptTurn: 1,
		RetryDiagnostics: []markdown.Diagnostic{{RuleID: "T1-HEADING", Path: "wiki/concepts/a.md", Severity: markdown.SeverityError, Message: "bad"}},
	})
	if !strings.Contains(promptWithDiags, "T1-HEADING") {
		t.Fatalf("expected diagnostics in prompt:\n%s", promptWithDiags)
	}

	runner, err := NewRunner(RunnerConfig{
		ServerBaseURL:     "https://" + wrkAddr,
		WorkerSecret:      "sec-xyz",
		TLSCAPath:         inst.Config.TLSCertPath,
		Executor:          execMock,
		HeartbeatInterval: 15 * time.Millisecond,
		PollWait:          40 * time.Millisecond,
		IdleBackoff:       10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRunner failed: %v", err)
	}

	// Empty queue RunOnce returns handled=false.
	if handled, err := runner.RunOnce(ctx); err != nil || handled {
		t.Fatalf("expected handled=false on empty queue, got %v %v", handled, err)
	}

	// Submit self-authored owner source (effective_trust = owner_trusted -> Tier A after retry_t1 repair).
	enq, err := inst.Coordinator.SubmitSource(ctx, &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeIngest}, GrantID: "g1",
	}, public.SubmitSourceInput{
		Title:           "Owner Architecture Notes",
		ContentMarkdown: "Internal architecture decisions.",
		SelfAuthored:    true,
	})
	if err != nil || enq.EffectiveTrust != auth.TrustOwnerTrusted {
		t.Fatalf("SubmitSource = %+v, %v", enq, err)
	}

	handled, err := runner.RunOnce(ctx)
	if err != nil || !handled || execMock.turns != 2 {
		t.Fatalf("expected handled=true in 2 turns (initial + retry_t1), got handled=%v turns=%d err=%v", handled, execMock.turns, err)
	}

	jobRec, _, err := inst.StateDB.GetJob(ctx, enq.ChangeID)
	if err != nil || jobRec.Status != state.StatusCommitted || jobRec.T1Retries != 1 || jobRec.ReviewTier != "A" {
		t.Fatalf("expected committed Tier A job with T1Retries=1, got %+v (%v)", jobRec, err)
	}
	pageBytes, err := os.ReadFile(filepath.Join(inst.Config.RepoRoot, "wiki/concepts/owner-notes.md"))
	if err != nil || !strings.Contains(string(pageBytes), "## Fixed Heading") {
		t.Fatalf("expected repaired page committed on main:\n%s (%v)", pageBytes, err)
	}

	// 3. Exercise continuous Runner.Run() loop + executor error -> sendFail() path!
	failExec := &failingOnceExecutor{}
	failRunner, err := NewRunner(RunnerConfig{
		ServerBaseURL: "https://" + wrkAddr,
		WorkerID:      "worker-fail",
		WorkerSecret:  "sec-xyz",
		TLSCAPath:     inst.Config.TLSCertPath,
		Executor:      failExec,
		PollWait:      30 * time.Millisecond,
		IdleBackoff:   10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	enqFail, err := inst.Coordinator.SubmitSource(ctx, &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeIngest}, GrantID: "g1",
	}, public.SubmitSourceInput{
		Title: "Failing Job", ContentMarkdown: "Will fail once.", SelfAuthored: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancelRun := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancelRun()
	_ = failRunner.Run(runCtx)
	if failExec.calls == 0 {
		t.Fatal("expected Runner.Run to claim and invoke failingOnceExecutor")
	}
	failedRec, _, err := inst.StateDB.GetJob(ctx, enqFail.ChangeID)
	if err != nil || failedRec.LastError == "" {
		t.Fatalf("expected sendFail to record LastError on job, got %+v (%v)", failedRec, err)
	}
}

type failingOnceExecutor struct {
	calls int
}

func (f *failingOnceExecutor) ExecuteTurn(_ context.Context, _ TurnInput) (*TurnOutput, error) {
	f.calls++
	return nil, errors.New("simulated harness crash")
}
