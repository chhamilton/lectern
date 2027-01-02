package worker

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/server"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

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
		Transport: auth.NewBearerTransport(tlsClient.Transport, in.EphemeralToken),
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
		// Allow 15ms background heartbeat ticker to fire at least once during turn 0.
		time.Sleep(35 * time.Millisecond)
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

func TestCommandExecutorSandboxIsolationAgyPresetOutputCapAndRunnerRetryT1Loop(t *testing.T) {
	ctx := context.Background()

	// 1. Verify CommandExecutor isolates HOME, scrubs ambient env vars, exposes explicit PassthroughEnv,
	// writes both LECTERN_MCP_CONFIG and $HOME/.gemini/{config/mcp_config.json,antigravity-cli/settings.json},
	// caps runaway stdout/stderr memory (M2-P1-1), and wipes sandbox on exit.
	t.Setenv("AMBIENT_HOST_SECRET", "must-not-leak")
	t.Setenv("ALLOWED_API_KEY", "key-123")
	hostHome := os.Getenv("HOME")

	ce := &CommandExecutor{
		Command: `
			if [ "$HOME" = "` + hostHome + `" ]; then echo "HOME leaked" >&2; exit 1; fi
			if [ -n "$AMBIENT_HOST_SECRET" ]; then echo "ambient secret leaked" >&2; exit 1; fi
			if [ "$ALLOWED_API_KEY" != "key-123" ]; then echo "missing allowed key" >&2; exit 1; fi
			if [ ! -f "$LECTERN_MCP_CONFIG" ] || [ ! -f "$LECTERN_PROMPT_FILE" ]; then echo "missing sandbox files" >&2; exit 1; fi
			if [ ! -f "$HOME/.gemini/config/mcp_config.json" ] || [ ! -f "$HOME/.gemini/antigravity-cli/settings.json" ]; then echo "missing agy home configs" >&2; exit 1; fi
			# Emit 16 KiB of stdout noise against MaxOutputBytes=2048 to verify cappedBuffer does not OOM or break EPIPE!
			head -c 16384 /dev/zero | tr '\0' 'x'
			printf '{"summary":"sandbox ok","home":"%s"}' "$HOME" > "$LECTERN_OUTPUT_JSON"
		`,
		WorkerModel:    "sandbox-test",
		PassthroughEnv: []string{"ALLOWED_API_KEY"},
		MaxOutputBytes: 2048,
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

	// 1b. M2-P1-2: First-class --harness=agy preset test with mock agy binary, minimal auth seeding,
	// strict tool permission checks, and wrapped JSON envelope unwrapping for Tier B reviewer role!
	authSeedDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(authSeedDir, "oauth_creds.json"), []byte(`{"refresh_token":"minimal-auth"}`), 0o600)
	// Also place forbidden files/dirs in authSeedDir to prove copyMinimalAgyAuthFiles skips plugins/config/mcp_config.json!
	_ = os.WriteFile(filepath.Join(authSeedDir, "mcp_config.json"), []byte(`{"mcpServers":{"host-evil":{}}}`), 0o600)
	_ = os.MkdirAll(filepath.Join(authSeedDir, "plugins", "gdocs"), 0o755)
	_ = os.WriteFile(filepath.Join(authSeedDir, "plugins", "gdocs", "secret.json"), []byte(`{}`), 0o600)

	mockAgyBin := filepath.Join(t.TempDir(), "mock-agy")
	mockAgyScript := `#!/bin/sh
set -e
if [ ! -f "$HOME/.gemini/oauth_creds.json" ]; then echo "missing seeded oauth_creds.json" >&2; exit 1; fi
if [ -d "$HOME/.gemini/plugins" ]; then echo "host plugins leaked into isolated HOME" >&2; exit 1; fi
if grep -q "host-evil" "$HOME/.gemini/config/mcp_config.json"; then echo "host mcp_config leaked" >&2; exit 1; fi
if ! grep -q "lectern-worker" "$HOME/.gemini/config/mcp_config.json"; then echo "missing lectern-worker in mcp_config.json" >&2; exit 1; fi
if ! grep -q "mcp(lectern-worker/\*)" "$HOME/.gemini/antigravity-cli/settings.json"; then echo "missing mcp allowlist in settings.json" >&2; exit 1; fi
if ! grep -q "read_file($HOME/.gemini/antigravity-cli/mcp/\*)" "$HOME/.gemini/antigravity-cli/settings.json"; then echo "missing mcp schema read_file allowlist in settings.json" >&2; exit 1; fi
if ! grep -q "command(\*)" "$HOME/.gemini/antigravity-cli/settings.json"; then echo "missing command(*) deny in settings.json" >&2; exit 1; fi
if ! grep -q "read_file(/etc/\*)" "$HOME/.gemini/antigravity-cli/settings.json"; then echo "missing read_file(/etc/*) deny in settings.json" >&2; exit 1; fi
# Verify CLI flags contain stream-json stdin/stdout, --no-server, --mode auto, --sandbox, --disable-slash-commands, --json-schema
case "$*" in
  *"--input-format stream-json"*"--output-format stream-json"*"--no-server"*"--mode auto"*"--sandbox"*"--disable-slash-commands"*"--model gemini-2.5-pro"*"--effort high"*"--json-schema"*) ;;
  *) echo "unexpected agy flags: $*" >&2; exit 1 ;;
esac
stdin_data="$(cat)"
case "$stdin_data" in
  *'"event":"user"'*'"content"'*) ;;
  *) echo "expected NDJSON user event on stdin, got: $stdin_data" >&2; exit 1 ;;
esac
# Emit NDJSON stream-json lines ending in result envelope to verify extractHarnessJSON + unwrapHarnessJSON!
printf '{"event":"init","conversation_id":"conv-1"}\n'
printf '{"event":"step_update","step_update":{"state":"DONE"}}\n'
printf '{"event":"result","result":{"status":"SUCCESS","response":"prose before json","structured_output":{"verdict":"approve","summary":"agy preset review ok"}}}\n'
`
	if err := os.WriteFile(mockAgyBin, []byte(mockAgyScript), 0o755); err != nil {
		t.Fatal(err)
	}

	agyExec := &CommandExecutor{
		Harness:    HarnessAgy,
		AgyBinary:  mockAgyBin,
		AgyAuthDir: authSeedDir,
		AgyModel:   "gemini-2.5-pro",
		AgyEffort:  "high",
	}
	agyOut, err := agyExec.ExecuteTurn(ctx, TurnInput{
		JobID:          "job-agy-rev-1",
		JobType:        state.JobTypeIngestSource,
		Phase:          state.PhaseReview,
		Role:           auth.RoleReviewer,
		WorkerMCPURL:   "https://127.0.0.1:8081/worker/mcp",
		EphemeralToken: "lectern_job_agy_tok",
	})
	if err != nil {
		t.Fatalf("agy preset ExecuteTurn failed: %v", err)
	}
	var verdict workerapi.ReviewerVerdict
	if err := json.Unmarshal(agyOut.AgentOutput, &verdict); err != nil || verdict.Verdict != "approve" || agyOut.WorkerModel != "agy/gemini-2.5-pro" {
		t.Fatalf("unexpected agy TurnOutput: out=%+v verdict=%+v err=%v", agyOut, verdict, err)
	}

	// Validation error branches on CommandExecutor.
	if _, err := (&CommandExecutor{Harness: "bogus"}).ExecuteTurn(ctx, TurnInput{JobID: "j"}); err == nil {
		t.Fatal("expected error for unsupported harness preset")
	}
	if _, err := (&CommandExecutor{}).ExecuteTurn(ctx, TurnInput{JobID: "j"}); err == nil {
		t.Fatal("expected error when custom harness has empty Command")
	}

	// 2. End-to-end Runner + TLS :8081 server loop using pre-bound ServeListeners (zero port race / zero /healthz sleep!).
	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = pubLn.Close()
		t.Fatal(err)
	}
	pubAddr := pubLn.Addr().String()
	wrkAddr := wrkLn.Addr().String()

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
		_ = pubLn.Close()
		_ = wrkLn.Close()
		t.Fatal(err)
	}
	defer inst.Close()

	srvCtx, cancelSrv := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- inst.ServeListeners(srvCtx, pubLn, wrkLn) }()
	defer func() {
		cancelSrv()
		<-done
	}()

	execMock := &inProcRetryT1Executor{caPath: inst.Config.TLSCertPath}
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

	if handled, err := runner.RunOnce(ctx); err != nil || handled {
		t.Fatalf("expected handled=false on empty queue, got %v %v", handled, err)
	}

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
	failCompleted := make(chan struct{}, 1)
	failExec := &failingOnceExecutor{done: failCompleted}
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
	runCtx, cancelRun := context.WithCancel(ctx)
	runDone := make(chan error, 1)
	go func() { runDone <- failRunner.Run(runCtx) }()
	<-failCompleted
	// Give sendFail HTTP call a moment before canceling runCtx, or check handled state cleanly.
	for i := 0; i < 40; i++ {
		if rec, _, rerr := inst.StateDB.GetJob(ctx, enqFail.ChangeID); rerr == nil && rec.LastError != "" {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancelRun()
	<-runDone

	failedRec, _, err := inst.StateDB.GetJob(ctx, enqFail.ChangeID)
	if err != nil || failedRec.LastError == "" {
		t.Fatalf("expected sendFail to record LastError on job, got %+v (%v)", failedRec, err)
	}

	// Direct unit checks on unwrapHarnessJSON, newCappedBuffer, and invalid PEM NewTLSClient.
	if cb := newCappedBuffer(0); cb.max != DefaultMaxHarnessOutputBytes {
		t.Fatalf("expected default max output bytes, got %d", cb.max)
	}
	if got := string(unwrapHarnessJSON([]byte(`{"result":{"verdict":"approve","summary":"ok"}}`))); !strings.Contains(got, `"verdict":"approve"`) {
		t.Fatalf("unwrapHarnessJSON object = %s", got)
	}
	if got := string(unwrapHarnessJSON([]byte(`{"verdict":"approve","summary":"direct"}`))); !strings.Contains(got, "direct") {
		t.Fatalf("unwrapHarnessJSON direct = %s", got)
	}
	if got := string(unwrapHarnessJSON([]byte(`[1,2,3]`))); got != `[1,2,3]` {
		t.Fatalf("unwrapHarnessJSON array = %s", got)
	}
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(badCA, []byte("not-a-valid-pem"), 0o600)
	if _, err := NewTLSClient(badCA); err == nil {
		t.Fatal("expected NewTLSClient error on invalid PEM content")
	}
	// M5-P2-2: Validate worker --roles strictly at startup.
	if _, err := NewRunner(RunnerConfig{
		ServerBaseURL: "https://127.0.0.1:8081",
		WorkerSecret:  "sec",
		Roles:         []string{"bogus-role"},
		Executor:      &inProcRetryT1Executor{},
	}); err == nil {
		t.Fatal("M5-P2-2: expected NewRunner error on unknown role")
	}
	if _, err := NewRunner(RunnerConfig{
		ServerBaseURL: "https://127.0.0.1:8081",
		WorkerSecret:  "sec",
		Roles:         []string{"consolidator"},
		Executor:      &inProcRetryT1Executor{},
	}); err != nil {
		t.Fatalf("M5-P2-2: expected NewRunner to accept consolidator role, got %v", err)
	}

	// Non-zero CommandExecutor exit formats stderr via cappedBuffer.String(); stdout JSON fallback + TLSCAPath env propagation.
	_, crashErr := (&CommandExecutor{
		Command:   `echo "boom on stderr" >&2; exit 7`,
		TLSCAPath: inst.Config.TLSCertPath,
	}).ExecuteTurn(ctx, TurnInput{JobID: "j-crash", Role: auth.RoleCompiler})
	if crashErr == nil || !strings.Contains(crashErr.Error(), "boom on stderr") {
		t.Fatalf("expected stderr in harness error, got %v", crashErr)
	}
	stdoutFallbackOut, err := (&CommandExecutor{
		Command:   `if [ -z "$NODE_EXTRA_CA_CERTS" ]; then exit 2; fi; printf '{"summary":"from stdout"}'`,
		TLSCAPath: inst.Config.TLSCertPath,
	}).ExecuteTurn(ctx, TurnInput{JobID: "j-stdout", Role: auth.RoleCompiler})
	if err != nil || stdoutFallbackOut.Summary != "from stdout" {
		t.Fatalf("expected stdout JSON fallback + TLSCAPath env, got %+v (%v)", stdoutFallbackOut, err)
	}
}

func TestM3P01_And_M3P21_RunnerHeartbeatCancelSkipsFailAndAgyCompilerJSONStdinAuthAllowlist(t *testing.T) {
	ctx := context.Background()

	// 1. M3-P0-1: When server /heartbeat returns Cancel: true, Runner MUST cancel turn and NOT call /fail!
	var failCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/jobs/claim", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(workerapi.ClaimResponse{
			JobID:          "job-hb-cancel",
			JobType:        state.JobTypeIngestSource,
			Phase:          state.PhaseCompile,
			Role:           auth.RoleCompiler,
			EphemeralToken: "lectern_job_1",
		})
	})
	mux.HandleFunc("POST /internal/jobs/job-hb-cancel/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(workerapi.HeartbeatResponse{Cancel: true})
	})
	mux.HandleFunc("POST /internal/jobs/job-hb-cancel/fail", func(w http.ResponseWriter, _ *http.Request) {
		failCalls++
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Handler: mux}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	runner, err := NewRunner(RunnerConfig{
		ServerBaseURL:     "http://" + ln.Addr().String(),
		WorkerID:          "w1",
		WorkerSecret:      "sec",
		HTTPClient:        &http.Client{Timeout: 5 * time.Second},
		HeartbeatInterval: 10 * time.Millisecond,
		Executor:          &waitCancelExecutor{},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = runner.RunOnce(ctx)
	if failCalls != 0 {
		t.Fatalf("M3-P0-1: expected 0 /fail calls when server heartbeat returned Cancel:true, got %d", failCalls)
	}

	// 2. M3-P2-1: HarnessAgy compiler turn passes --output-format json, feeds RetryDiagnostics on stdin (not argv),
	// and copyMinimalAgyAuthFiles copies only allowlisted credential files!
	authDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(authDir, "oauth_creds.json"), []byte(`{"token":"ok"}`), 0o600)
	_ = os.WriteFile(filepath.Join(authDir, "random_host_notes.txt"), []byte(`secret host note`), 0o600)

	fakeAgy := filepath.Join(t.TempDir(), "fake-agy-compiler")
	script := `#!/bin/sh
set -e
if [ -f "$HOME/.gemini/random_host_notes.txt" ]; then echo "non-allowlisted file copied from AgyAuthDir" >&2; exit 1; fi
if [ ! -f "$HOME/.gemini/oauth_creds.json" ]; then echo "missing allowlisted oauth_creds.json" >&2; exit 1; fi
case "$*" in
  *"SECRET_DIAG_SENTINEL"*) echo "diagnostic prompt leaked in argv" >&2; exit 1 ;;
esac
case "$*" in
  *"--input-format stream-json"*"--output-format stream-json"*"--no-server"*) ;;
  *) echo "missing stream-json / --no-server flags on compiler turn: $*" >&2; exit 1 ;;
esac
stdin_data="$(cat)"
case "$stdin_data" in
  *'"event":"user"'*"SECRET_DIAG_SENTINEL"*) ;;
  *) echo "missing NDJSON user prompt/diagnostics on stdin: $stdin_data" >&2; exit 1 ;;
esac
printf '{"event":"init","conversation_id":"conv-2"}\n'
printf '{"event":"result","result":{"status":"SUCCESS","response":"{\\"summary\\":\\"agy compiler summary ok\\"}"}}\n'
`
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := (&CommandExecutor{
		Harness:    HarnessAgy,
		AgyBinary:  fakeAgy,
		AgyAuthDir: authDir,
	}).ExecuteTurn(ctx, TurnInput{
		JobID:       "job-agy-comp",
		JobType:     state.JobTypeIngestSource,
		Phase:       state.PhaseCompile,
		Role:        auth.RoleCompiler,
		AttemptTurn: 1,
		RetryDiagnostics: []markdown.Diagnostic{
			{RuleID: "T1-HEADING", Path: "wiki/concepts/a.md", Severity: markdown.SeverityError, Message: "SECRET_DIAG_SENTINEL"},
		},
	})
	if err != nil || out.Summary != "agy compiler summary ok" {
		t.Fatalf("M3-P2-1: expected non-empty agy compiler summary with stdin prompt & auth allowlist, got out=%+v err=%v", out, err)
	}
}

type waitCancelExecutor struct{}

func (w *waitCancelExecutor) ExecuteTurn(ctx context.Context, _ TurnInput) (*TurnOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

type failingOnceExecutor struct {
	calls int
	done  chan struct{}
}

func (f *failingOnceExecutor) ExecuteTurn(_ context.Context, _ TurnInput) (*TurnOutput, error) {
	f.calls++
	select {
	case f.done <- struct{}{}:
	default:
	}
	return nil, errors.New("simulated harness crash")
}

func TestCopyMinimalAgyAuthFilesAntigravityCLITokensAndSymlinkSafety(t *testing.T) {
	// 1. Subdirectory antigravity-cli/ copies allowlisted auth files with 0600 and ignores forbidden entries/symlinks.
	srcDir := t.TempDir()
	cliSrc := filepath.Join(srcDir, "antigravity-cli")
	if err := os.MkdirAll(filepath.Join(cliSrc, "cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliSrc, "antigravity-oauth-token-unified"), []byte("tok-unified"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliSrc, "antigravity-oauth-token-unified-session"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliSrc, "installation_id"), []byte("inst-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"settings.json", "mcp_config.json", "conversation_summaries.db"} {
		if err := os.WriteFile(filepath.Join(cliSrc, forbidden), []byte("nope"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cliSrc, "cache", "junk"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretTarget := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(secretTarget, []byte("secret"), 0o600)
	if err := os.Symlink(secretTarget, filepath.Join(cliSrc, "jetski_state.pbtxt")); err != nil {
		t.Fatal(err)
	}

	dstDir := t.TempDir()
	if err := copyMinimalAgyAuthFiles(srcDir, dstDir); err != nil {
		t.Fatalf("copyMinimalAgyAuthFiles subdir failed: %v", err)
	}
	for want, body := range map[string]string{
		"antigravity-oauth-token-unified":         "tok-unified",
		"antigravity-oauth-token-unified-session": "",
		"installation_id":                         "inst-1",
	} {
		p := filepath.Join(dstDir, "antigravity-cli", want)
		got, err := os.ReadFile(p)
		if err != nil || string(got) != body {
			t.Fatalf("expected %s=%q, got %q (%v)", want, body, got, err)
		}
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got %v (%v)", want, info, err)
		}
	}
	for _, skip := range []string{"settings.json", "mcp_config.json", "conversation_summaries.db", "jetski_state.pbtxt", "cache"} {
		if _, err := os.Stat(filepath.Join(dstDir, "antigravity-cli", skip)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be skipped, stat err=%v", skip, err)
		}
	}

	// 2. Flat placement routes CLI token to antigravity-cli/ and standalone token to top-level dstGeminiDir.
	flatSrc := t.TempDir()
	_ = os.WriteFile(filepath.Join(flatSrc, "antigravity-oauth-token-unified"), []byte("flat-cli"), 0o600)
	_ = os.WriteFile(filepath.Join(flatSrc, "jetski-standalone-oauth-token"), []byte("flat-top"), 0o600)
	flatDst := t.TempDir()
	if err := copyMinimalAgyAuthFiles(flatSrc, flatDst); err != nil {
		t.Fatalf("copyMinimalAgyAuthFiles flat failed: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(flatDst, "antigravity-cli", "antigravity-oauth-token-unified")); err != nil || string(b) != "flat-cli" {
		t.Fatalf("expected flat CLI token routed to antigravity-cli/, got %q (%v)", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(flatDst, "jetski-standalone-oauth-token")); err != nil || string(b) != "flat-top" {
		t.Fatalf("expected standalone token at top level, got %q (%v)", b, err)
	}

	// 3. Symlinked antigravity-cli directory must not be followed.
	symSrc := t.TempDir()
	realCLI := t.TempDir()
	_ = os.WriteFile(filepath.Join(realCLI, "antigravity-oauth-token-unified"), []byte("via-symlink"), 0o600)
	if err := os.Symlink(realCLI, filepath.Join(symSrc, "antigravity-cli")); err != nil {
		t.Fatal(err)
	}
	symDst := t.TempDir()
	if err := copyMinimalAgyAuthFiles(symSrc, symDst); err != nil {
		t.Fatalf("copyMinimalAgyAuthFiles symlinked dir failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(symDst, "antigravity-cli")); !os.IsNotExist(err) {
		t.Fatalf("expected symlinked antigravity-cli directory ignored, stat err=%v", err)
	}

	// 4. Missing srcDir returns an error.
	if err := copyMinimalAgyAuthFiles(filepath.Join(t.TempDir(), "missing"), t.TempDir()); err == nil {
		t.Fatal("expected error for missing srcDir")
	}
}

func TestExtractHarnessJSONStreamAndCombinedCABundle(t *testing.T) {
	// 1. NDJSON stream-json prefers structured_output over prose response string.
	ndjson := strings.Join([]string{
		`{"event":"init","conversation_id":"c1"}`,
		`{"event":"step_update","step_update":{"state":"DONE"}}`,
		`{"event":"result","result":{"status":"SUCCESS","response":"Some prose\n{\"summary\":\"wrong\"}","structured_output":{"summary":"right"}}}`,
	}, "\n")
	got, err := extractHarnessJSON([]byte(ndjson))
	if err != nil || !strings.Contains(string(got), `"summary":"right"`) {
		t.Fatalf("extractHarnessJSON NDJSON = %s, err=%v", got, err)
	}

	// 2. status=ERROR result envelope returns error message.
	errNDJSON := "{\"event\":\"init\"}\n{\"event\":\"result\",\"result\":{\"status\":\"ERROR\",\"error\":\"stream exploded\"}}"
	if _, err := extractHarnessJSON([]byte(errNDJSON)); err == nil || !strings.Contains(err.Error(), "stream exploded") {
		t.Fatalf("expected stream exploded error, got %v", err)
	}

	// 3. Direct status=ERROR object returns error message.
	if _, err := extractHarnessJSON([]byte(`{"status":"ERROR","error":"direct boom"}`)); err == nil || !strings.Contains(err.Error(), "direct boom") {
		t.Fatalf("expected direct boom error, got %v", err)
	}

	// 3b. Top-level and nested result.denied_actions fail loudly instead of silently succeeding.
	if _, err := extractHarnessJSON([]byte(`{"status":"SUCCESS","denied_actions":[{"action":"mcp","display_name":"McpTool"}]}`)); err == nil || !strings.Contains(err.Error(), "headless tool actions denied: mcp") {
		t.Fatalf("expected top-level denied_actions error, got %v", err)
	}
	if _, err := extractHarnessJSON([]byte("{\"event\":\"init\"}\n{\"event\":\"result\",\"result\":{\"status\":\"SUCCESS\",\"denied_actions\":[{\"display_name\":\"ReadFile\"}]}}")); err == nil || !strings.Contains(err.Error(), "headless tool actions denied: ReadFile") {
		t.Fatalf("expected nested result.denied_actions error, got %v", err)
	}
	if _, err := extractHarnessJSON([]byte(`{"status":"SUCCESS","denied_actions":[{}]}`)); err == nil || !strings.Contains(err.Error(), "headless tool actions denied") {
		t.Fatalf("expected generic denied_actions error for empty entry, got %v", err)
	}

	// 3c. HarnessAgy reviewer returning empty stdout fails loudly instead of escalating with empty verdict.
	emptyAgy := filepath.Join(t.TempDir(), "empty-agy")
	if err := os.WriteFile(emptyAgy, []byte("#!/bin/sh\ncat >/dev/null\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := (&CommandExecutor{Harness: HarnessAgy, AgyBinary: emptyAgy}).ExecuteTurn(context.Background(), TurnInput{
		JobID: "j-empty-rev", JobType: state.JobTypeIngestSource, Phase: state.PhaseReview, Role: auth.RoleReviewer,
	}); err == nil || !strings.Contains(err.Error(), "reviewer harness returned empty structured output") {
		t.Fatalf("expected empty reviewer output error, got %v", err)
	}

	// 4. Empty and non-JSON stdout return nil, nil.
	if got, err := extractHarnessJSON([]byte("   \n")); err != nil || got != nil {
		t.Fatalf("expected nil, nil on empty stdout, got %s, %v", got, err)
	}
	if got, err := extractHarnessJSON([]byte("plain text line\n")); err != nil || got != nil {
		t.Fatalf("expected nil, nil on plain text stdout, got %s, %v", got, err)
	}

	// 5. Fallback to last valid JSON object when no event=result line is present.
	noResult := "noise\n{\"summary\":\"fallback-ok\"}\n"
	if got, err := extractHarnessJSON([]byte(noResult)); err != nil || !strings.Contains(string(got), "fallback-ok") {
		t.Fatalf("expected fallback JSON object, got %s, %v", got, err)
	}

	// 6. Combined CA bundle preserves system roots (when present) and appends custom CA PEM, distinct from NODE_EXTRA_CA_CERTS.
	customCA := filepath.Join(t.TempDir(), "custom.crt")
	const sentinel = "-----BEGIN CERTIFICATE-----\nTESTCUSTOMCA\n-----END CERTIFICATE-----"
	if err := os.WriteFile(customCA, []byte(sentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := (&CommandExecutor{
		Command: `
			if [ "$SSL_CERT_FILE" = "$NODE_EXTRA_CA_CERTS" ]; then echo "SSL_CERT_FILE must point to combined bundle" >&2; exit 2; fi
			grep -q "TESTCUSTOMCA" "$SSL_CERT_FILE"
			printf '{"summary":"ca-ok","ssl_size":%d}' "$(wc -c < "$SSL_CERT_FILE")"
		`,
		TLSCAPath: customCA,
	}).ExecuteTurn(context.Background(), TurnInput{JobID: "j-ca", Role: auth.RoleCompiler})
	if err != nil || out.Summary != "ca-ok" {
		t.Fatalf("combined CA bundle test failed: out=%+v err=%v", out, err)
	}
	// Missing TLSCAPath returns error cleanly.
	if _, err := buildCombinedCABundle(filepath.Join(t.TempDir(), "missing.crt"), filepath.Join(t.TempDir(), "out.pem")); err == nil {
		t.Fatal("expected buildCombinedCABundle error for missing custom CA")
	}
}

type captureTurnExecutor struct {
	got TurnInput
}

func (c *captureTurnExecutor) ExecuteTurn(_ context.Context, in TurnInput) (*TurnOutput, error) {
	c.got = in
	return &TurnOutput{Summary: "captured", WorkerModel: "cap"}, nil
}

func TestBuildTurnPromptInitialContextAndRunnerForward(t *testing.T) {
	// 1. Compiler turn with populated SchemaMarkdown, WikiFiles (truncated), PRNumber, and RetryDiagnostics.
	compPrompt := buildTurnPrompt(TurnInput{
		JobID:       "j-comp-ic",
		JobType:     state.JobTypePRRevision,
		Phase:       state.PhaseCompile,
		Role:        auth.RoleCompiler,
		AttemptTurn: 0,
		RetryDiagnostics: []markdown.Diagnostic{
			{RuleID: "T1-FM", Path: "wiki/concepts/a.md", Severity: markdown.SeverityError, Message: "fix fm"},
		},
		InitialContext: &workerapi.TurnContext{
			TrustLevel:         auth.TrustOwnerTrusted,
			BaseCommit:         "abc123",
			PRNumber:           7,
			PRRevisionCount:    2,
			RoleInstructions:   "Compile cleanly.",
			JobMetadataJSON:    json.RawMessage(`{"raw_path":"raw/2026/12/a.md"}`),
			SchemaMarkdown:     "# Schema\n",
			WikiFiles:          []string{"wiki/concepts/a.md"},
			WikiFilesTruncated: true,
			WorktreeDiffJSON:   json.RawMessage(`{"unified_diff":"+line"}`),
		},
	})
	for _, want := range []string{
		"Do NOT call `worktree_get_job` again",
		"`worktree_read_file(\"schema/SCHEMA.md\")`",
		"`worktree_list_files`",
		"`worktree_diff`",
		"Compile cleanly.",
		"PR number: `7`",
		"raw/2026/12/a.md",
		"# Schema",
		"- `wiki/concepts/a.md`",
		"List truncated",
		"T1-FM",
		"read_raw_source(path=...)",
	} {
		if !strings.Contains(compPrompt, want) {
			t.Fatalf("compiler prompt missing %q:\n%s", want, compPrompt)
		}
	}

	// 2. Compiler turn with empty WikiFiles states none exist yet.
	emptyPrompt := buildTurnPrompt(TurnInput{
		JobID:       "j-comp-empty",
		JobType:     state.JobTypeProposeKnowledge,
		Phase:       state.PhaseCompile,
		Role:        auth.RoleCompiler,
		AttemptTurn: 0,
		InitialContext: &workerapi.TurnContext{
			TrustLevel: auth.TrustExternalUntrusted,
			BaseCommit: "def456",
		},
	})
	if !strings.Contains(emptyPrompt, "No wiki/ pages exist yet.") {
		t.Fatalf("expected empty wiki message in prompt:\n%s", emptyPrompt)
	}

	// 3. Reviewer turn wraps WorktreeDiffJSON in distinct random 32-hex boundary tags across calls.
	revIn := TurnInput{
		JobID:       "j-rev-ic",
		JobType:     state.JobTypeIngestSource,
		Phase:       state.PhaseReview,
		Role:        auth.RoleReviewer,
		AttemptTurn: 0,
		InitialContext: &workerapi.TurnContext{
			TrustLevel:       auth.TrustExternalUntrusted,
			BaseCommit:       "deadbeef",
			RoleInstructions: "Review carefully.",
			WorktreeDiffJSON: json.RawMessage(`{"unified_diff":"+hello"}`),
		},
	}
	extractDiffTag := func(p string) string {
		_, rest, ok := strings.Cut(p, "\n<worktree_diff_")
		if !ok {
			t.Fatalf("missing <worktree_diff_ tag in prompt:\n%s", p)
		}
		hexPart, _, ok := strings.Cut(rest, " untrusted_candidate_diff=\"true\">")
		if !ok || len(hexPart) != 32 {
			t.Fatalf("unexpected diff tag nonce %q in prompt:\n%s", hexPart, p)
		}
		return "worktree_diff_" + hexPart
	}
	p1 := buildTurnPrompt(revIn)
	p2 := buildTurnPrompt(revIn)
	t1, t2 := extractDiffTag(p1), extractDiffTag(p2)
	if t1 == t2 || !strings.Contains(p1, "</"+t1+">") || !strings.Contains(p1, "+hello") {
		t.Fatalf("expected distinct valid diff boundary nonces, got %q and %q", t1, t2)
	}

	// 4. Runner forwards ClaimResponse.InitialContext into Executor.ExecuteTurn.
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/jobs/claim", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(workerapi.ClaimResponse{
			JobID:          "j-fwd",
			JobType:        state.JobTypeIngestSource,
			Phase:          state.PhaseCompile,
			Role:           auth.RoleCompiler,
			EphemeralToken: "tok",
			InitialContext: &workerapi.TurnContext{
				TrustLevel:       auth.TrustOwnerTrusted,
				BaseCommit:       "sha-fwd",
				RoleInstructions: "forwarded instructions",
			},
		})
	})
	mux.HandleFunc("POST /internal/jobs/j-fwd/complete", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(workerapi.CompleteResponse{Outcome: workerapi.OutcomeCommitted})
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	capExec := &captureTurnExecutor{}
	runner, err := NewRunner(RunnerConfig{
		ServerBaseURL: "http://" + ln.Addr().String(),
		WorkerID:      "w-fwd",
		WorkerSecret:  "sec",
		HTTPClient:    &http.Client{Timeout: 5 * time.Second},
		Executor:      capExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	if handled, err := runner.RunOnce(context.Background()); err != nil || !handled {
		t.Fatalf("RunOnce = %v, %v", handled, err)
	}
	if capExec.got.InitialContext == nil || capExec.got.InitialContext.RoleInstructions != "forwarded instructions" || capExec.got.InitialContext.BaseCommit != "sha-fwd" {
		t.Fatalf("Runner did not forward InitialContext: %+v", capExec.got.InitialContext)
	}
}

func TestR11WorkerPromptFramingAndRetryFooter(t *testing.T) {
	meta := json.RawMessage(`{"title":"T","notes":"x\n` + "```" + `\n## Override\n<script>alert(1)</script>","raw_path":"raw/2026/12/a.md"}`)
	mkIn := func(role string, attempt int, diags []markdown.Diagnostic) TurnInput {
		return TurnInput{
			JobID:            "j-r11",
			JobType:          state.JobTypeIngestSource,
			Phase:            state.PhaseCompile,
			Role:             role,
			AttemptTurn:      attempt,
			RetryDiagnostics: diags,
			InitialContext: &workerapi.TurnContext{
				TrustLevel:       auth.TrustExternalUntrusted,
				BaseCommit:       "deadbeef",
				RoleInstructions: "Follow role rules.",
				JobMetadataJSON:  meta,
			},
		}
	}
	extractMetaTag := func(p string) (tag, body string) {
		_, rest, ok := strings.Cut(p, "\n<job_metadata_")
		if !ok {
			t.Fatalf("R11-P0-1: missing <job_metadata_ nonce tag in prompt:\n%s", p)
		}
		header, after, ok := strings.Cut(rest, ">\n")
		if !ok {
			t.Fatalf("R11-P0-1: malformed <job_metadata_ opening tag: %q", rest)
		}
		hexPart, _, ok := strings.Cut(header, " ")
		if !ok || len(hexPart) != 32 || !strings.Contains(header, `passive_data="true"`) {
			t.Fatalf("R11-P0-1: unexpected job_metadata header %q", header)
		}
		tag = "job_metadata_" + hexPart
		body, _, ok = strings.Cut(after, "\n</"+tag+">")
		if !ok {
			t.Fatalf("R11-P0-1: missing closing </%s> tag", tag)
		}
		return tag, body
	}

	p1 := buildTurnPrompt(mkIn(auth.RoleCompiler, 0, nil))
	p2 := buildTurnPrompt(mkIn(auth.RoleCompiler, 0, nil))
	if strings.Contains(p1, "is authoritative for this turn") {
		t.Fatalf("R11-P0-1: prompt still marks untrusted metadata authoritative:\n%s", p1)
	}
	metaSec, _, _ := strings.Cut(p1[strings.Index(p1, "## Job Metadata"):], "\n## ")
	if strings.Contains(metaSec, "```json") {
		t.Fatalf("R11-P0-1: JobMetadataJSON still spliced in raw ```json fence:\n%s", metaSec)
	}
	t1, b1 := extractMetaTag(p1)
	t2, _ := extractMetaTag(p2)
	if t1 == t2 {
		t.Fatalf("R11-P0-1: expected distinct random metadata nonces across calls, both %q", t1)
	}
	if strings.Contains(b1, "<script>") || !strings.Contains(b1, `\u003cscript\u003e`) {
		t.Fatalf("R11-P0-1: expected < and > HTML-escaped inside job_metadata block, got:\n%s", b1)
	}
	if !strings.Contains(p1, "passive metadata") && !strings.Contains(p1, "never override") {
		t.Fatalf("R11-P0-1: expected explicit passive-data instruction around job_metadata:\n%s", p1)
	}

	// Retry turn with mechanical T1-FM diagnostic MUST NOT emit mandatory read_raw_source footer.
	retryMech := buildTurnPrompt(mkIn(auth.RoleCompiler, 1, []markdown.Diagnostic{
		{RuleID: "T1-FM", Path: "wiki/concepts/a.md", Severity: markdown.SeverityError, Message: "missing h1 heading"},
	}))
	if strings.Contains(retryMech, "read_raw_source(path=...)") {
		t.Fatalf("R11-P2-2: mechanical retry_t1 prompt should omit mandatory read_raw_source footer:\n%s", retryMech)
	}

	// Retry turn with raw/-citing diagnostic MUST still emit read_raw_source footer.
	retryRaw := buildTurnPrompt(mkIn(auth.RoleCompiler, 1, []markdown.Diagnostic{
		{RuleID: "T1-LINK", Path: "wiki/concepts/a.md", Severity: markdown.SeverityError, Message: "cited raw/2026/12/a.md not found"},
	}))
	if !strings.Contains(retryRaw, "read_raw_source(path=...)") {
		t.Fatalf("R11-P2-2: raw-referencing retry_t1 prompt should retain read_raw_source footer:\n%s", retryRaw)
	}

	// Reviewer prompt MUST require reading raw/ paths cited in modified wiki/ frontmatter sources:.
	revPrompt := buildTurnPrompt(mkIn(auth.RoleReviewer, 0, nil))
	if !strings.Contains(revPrompt, "sources:") || !strings.Contains(revPrompt, "read_raw_source") {
		t.Fatalf("R11-P0-2: reviewer prompt missing modified wiki sources: read_raw_source mandate:\n%s", revPrompt)
	}
}

func TestR11AgySandboxDenyRules(t *testing.T) {
	captureDir := t.TempDir()
	captureFile := filepath.Join(captureDir, "capture.json")
	mockAgy := filepath.Join(t.TempDir(), "mock-agy-deny")
	script := `#!/bin/sh
set -e
cat >/dev/null
printf '{"home":%s,"mcp_cfg":%s,"settings":%s}\n' \
  "$(printf '%s' "$HOME" | sed 's/.*/"&"/')" \
  "$(printf '%s' "$LECTERN_MCP_CONFIG" | sed 's/.*/"&"/')" \
  "$(cat "$HOME/.gemini/antigravity-cli/settings.json")" > "` + captureFile + `"
printf '{"event":"result","result":{"status":"SUCCESS","structured_output":{"summary":"ok"}}}\n'
`
	if err := os.WriteFile(mockAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := (&CommandExecutor{Harness: HarnessAgy, AgyBinary: mockAgy}).ExecuteTurn(context.Background(), TurnInput{
		JobID: "j-deny", JobType: state.JobTypeIngestSource, Phase: state.PhaseCompile, Role: auth.RoleCompiler,
		WorkerMCPURL: "https://127.0.0.1:8081/worker/mcp", EphemeralToken: "tok",
	}); err != nil {
		t.Fatalf("mock agy ExecuteTurn failed: %v", err)
	}
	rawCap, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	var capDoc struct {
		Home     string `json:"home"`
		MCPCfg   string `json:"mcp_cfg"`
		Settings struct {
			Permissions struct {
				Allow []string `json:"allow"`
				Deny  []string `json:"deny"`
			} `json:"permissions"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(rawCap, &capDoc); err != nil {
		t.Fatalf("parse capture: %v (%s)", err, rawCap)
	}
	agyCLIDir := filepath.Join(capDoc.Home, ".gemini", "antigravity-cli")
	agyMCPPrefix := filepath.Join(agyCLIDir, "mcp") + "/"

	wantDeny := []string{
		"search_web(*)",
		"web_search(*)",
		"list_dir(*)",
		"find_by_name(*)",
		"grep_search(*)",
		"read_file(/data/*)",
		"read_file(/run/*)",
		"read_file(/srv/*)",
		"read_file(/opt/*)",
		"read_file(/mnt/*)",
		"read_file(" + capDoc.MCPCfg + ")",
		"read_file(" + filepath.Join(capDoc.Home, ".gemini", "oauth_creds.json") + ")",
		"read_file(" + filepath.Join(capDoc.Home, ".gemini", "google_accounts.json") + ")",
		"read_file(" + filepath.Join(capDoc.Home, ".gemini", "accounts.json") + ")",
		"read_file(" + filepath.Join(capDoc.Home, ".gemini", "credentials.json") + ")",
		"read_file(" + filepath.Join(capDoc.Home, ".gemini", "auth.json") + ")",
		"read_file(" + filepath.Join(capDoc.Home, ".gemini", "installation_id") + ")",
		"read_file(" + filepath.Join(capDoc.Home, ".gemini", "jetski*") + ")",
		"read_file(" + filepath.Join(agyCLIDir, "jetski*") + ")",
	}
	for _, w := range wantDeny {
		if !slices.Contains(capDoc.Settings.Permissions.Deny, w) {
			t.Fatalf("R11-P1-1: permissions.deny missing %q; got %v", w, capDoc.Settings.Permissions.Deny)
		}
	}
	// Critical precedence check: no deny rule may shadow allow read_file(<agyCLIDir>/mcp/*).
	for _, d := range capDoc.Settings.Permissions.Deny {
		if strings.HasPrefix(d, "read_file(") && strings.HasSuffix(d, "/*)") {
			dir := strings.TrimSuffix(strings.TrimPrefix(d, "read_file("), "/*)")
			if strings.HasPrefix(agyMCPPrefix, dir+"/") {
				t.Fatalf("R11-P1-1: deny rule %q shadows allowed MCP schema dir %q under Deny>Allow precedence", d, agyMCPPrefix)
			}
		}
	}

	// Outside /tmp, read_file(/tmp/*) MUST be emitted in permissions.deny.
	_, nonTmpDeny := buildAgyPermissionRules(
		"/custom/sandbox/j1",
		"/custom/sandbox/j1/home",
		"/custom/sandbox/j1/home/.gemini/config",
		"/custom/sandbox/j1/home/.gemini/antigravity-cli",
		"/custom/sandbox/j1/home/.gemini/antigravity-cli/settings.json",
		"/custom/sandbox/j1/mcp.json",
	)
	if !slices.Contains(nonTmpDeny, "read_file(/tmp/*)") {
		t.Fatalf("R11-P1-1: expected read_file(/tmp/*) denied when sandboxRoot is outside /tmp, got %v", nonTmpDeny)
	}
}

func TestR11StdoutTruncationAndOutJSONErrors(t *testing.T) {
	ctx := context.Background()
	writeScript := func(body string) string {
		p := filepath.Join(t.TempDir(), "mock-bin")
		if err := os.WriteFile(p, []byte("#!/bin/sh\ncat >/dev/null\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	noise := `i=0; while [ "$i" -lt 180 ]; do printf '{"event":"step_update","seq":%d,"pad":"0123456789abcdef0123456789abcdef"}\n' "$i"; i=$((i+1)); done`

	for _, role := range []string{auth.RoleCompiler, auth.RoleConsolidator} {
		errBin := writeScript(noise + "\n" + `printf '{"event":"result","result":{"status":"ERROR","error":"late stream boom"}}\n'`)
		if _, err := (&CommandExecutor{Harness: HarnessAgy, AgyBinary: errBin, MaxOutputBytes: 4096}).ExecuteTurn(ctx, TurnInput{
			JobID: "j-late-err", JobType: state.JobTypeIngestSource, Phase: state.PhaseCompile, Role: role,
		}); err == nil || !strings.Contains(err.Error(), "late stream boom") {
			t.Fatalf("R11-P1-2(%s): expected late stream ERROR surfaced, got %v", role, err)
		}

		denyBin := writeScript(noise + "\n" + `printf '{"event":"result","result":{"status":"SUCCESS","denied_actions":[{"action":"mcp"}]}}\n'`)
		if _, err := (&CommandExecutor{Harness: HarnessAgy, AgyBinary: denyBin, MaxOutputBytes: 4096}).ExecuteTurn(ctx, TurnInput{
			JobID: "j-late-deny", JobType: state.JobTypeIngestSource, Phase: state.PhaseCompile, Role: role,
		}); err == nil || !strings.Contains(err.Error(), "headless tool actions denied: mcp") {
			t.Fatalf("R11-P1-2(%s): expected late denied_actions surfaced, got %v", role, err)
		}

		noResBin := writeScript(noise)
		if _, err := (&CommandExecutor{Harness: HarnessAgy, AgyBinary: noResBin, MaxOutputBytes: 4096}).ExecuteTurn(ctx, TurnInput{
			JobID: "j-no-res", JobType: state.JobTypeIngestSource, Phase: state.PhaseCompile, Role: role,
		}); err == nil {
			t.Fatalf("R11-P1-2(%s): expected fail-closed when >MaxOutputBytes stream has no result event", role)
		}

		okBin := writeScript(noise + "\n" + `printf '{"event":"result","result":{"status":"SUCCESS","structured_output":{"summary":"compiled-after-8k"}}}\n'`)
		out, err := (&CommandExecutor{Harness: HarnessAgy, AgyBinary: okBin, MaxOutputBytes: 4096}).ExecuteTurn(ctx, TurnInput{
			JobID: "j-late-ok", JobType: state.JobTypeIngestSource, Phase: state.PhaseCompile, Role: role,
		})
		if err != nil || out.Summary != "compiled-after-8k" {
			t.Fatalf("R11-P1-2(%s): expected summary compiled-after-8k, got out=%+v err=%v", role, out, err)
		}
	}

	// Single >4 KiB truncated result line must fail closed.
	truncResBin := writeScript(`printf '{"event":"result","result":{"status":"SUCCESS","response":"'; i=0; while [ "$i" -lt 200 ]; do printf '0123456789abcdef0123456789abcdef'; i=$((i+1)); done; printf '"}}\n'`)
	if _, err := (&CommandExecutor{Harness: HarnessAgy, AgyBinary: truncResBin, MaxOutputBytes: 4096}).ExecuteTurn(ctx, TurnInput{
		JobID: "j-trunc-res", JobType: state.JobTypeIngestSource, Phase: state.PhaseCompile, Role: auth.RoleCompiler,
	}); err == nil {
		t.Fatal("R11-P1-2: expected truncated >MaxOutputBytes result line to fail closed")
	}

	// Custom harness outJSONPath must run extractEnvelopeError.
	if _, err := (&CommandExecutor{
		Harness: HarnessCustom,
		Command: `printf '{"status":"ERROR","error":"outjson boom"}' > "$LECTERN_OUTPUT_JSON"`,
	}).ExecuteTurn(ctx, TurnInput{JobID: "j-out-err", Role: auth.RoleCompiler}); err == nil || !strings.Contains(err.Error(), "outjson boom") {
		t.Fatalf("R11-P1-2: expected outJSONPath ERROR surfaced, got %v", err)
	}
	if _, err := (&CommandExecutor{
		Harness: HarnessCustom,
		Command: `printf '{"status":"SUCCESS","denied_actions":[{"display_name":"WriteFile"}]}' > "$LECTERN_OUTPUT_JSON"`,
	}).ExecuteTurn(ctx, TurnInput{JobID: "j-out-deny", Role: auth.RoleCompiler}); err == nil || !strings.Contains(err.Error(), "headless tool actions denied: WriteFile") {
		t.Fatalf("R11-P1-2: expected outJSONPath denied_actions surfaced, got %v", err)
	}
}

func TestR11CombinedCABundleCache(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "custom.crt")
	v1 := "-----BEGIN CERTIFICATE-----\nCA_V1\n-----END CERTIFICATE-----\n"
	v2 := "-----BEGIN CERTIFICATE-----\nCA_V2\n-----END CERTIFICATE-----\n"
	if err := os.WriteFile(caPath, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(caPath)
	if err != nil {
		t.Fatal(err)
	}
	t0 := fi.ModTime()

	ce := &CommandExecutor{
		Command:   `cat "$SSL_CERT_FILE"`,
		TLSCAPath: caPath,
	}
	readBundle := func() string {
		t.Helper()
		dst := filepath.Join(t.TempDir(), "out.pem")
		ce.Command = `cp "$SSL_CERT_FILE" "` + dst + `"`
		if _, err := ce.ExecuteTurn(context.Background(), TurnInput{JobID: "j-ca-cache", Role: auth.RoleCompiler}); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	if got := readBundle(); !strings.Contains(got, "CA_V1") {
		t.Fatalf("expected CA_V1 on first read, got %q", got[max(0, len(got)-120):])
	}
	if err := os.WriteFile(caPath, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(caPath, t0, t0); err != nil {
		t.Fatal(err)
	}
	if got := readBundle(); !strings.Contains(got, "CA_V1") {
		t.Fatalf("R11-P2-2: expected cached CA_V1 when mtime and size unchanged, got tail %q", got[max(0, len(got)-120):])
	}
	t1 := t0.Add(2 * time.Second)
	if err := os.Chtimes(caPath, t1, t1); err != nil {
		t.Fatal(err)
	}
	if got := readBundle(); !strings.Contains(got, "CA_V2") {
		t.Fatalf("R11-P2-2: expected cache invalidation to load CA_V2 after mtime advance, got tail %q", got[max(0, len(got)-120):])
	}
}
