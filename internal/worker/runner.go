package worker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/server"
)

// TurnInput carries per-turn context for a leased worker job (initial turn or in-place retry_t1).
type TurnInput struct {
	JobID            string
	JobType          string
	Phase            string
	Role             string
	WorkerMCPURL     string
	EphemeralToken   string
	AttemptTurn      int
	RetryDiagnostics []markdown.Diagnostic
}

// TurnOutput captures the completed result of one executor turn.
type TurnOutput struct {
	Summary     string
	WorkerModel string
	AgentOutput json.RawMessage
}

// Executor executes one leased LLM compilation, T1-repair, review, or consolidation turn.
type Executor interface {
	ExecuteTurn(ctx context.Context, in TurnInput) (*TurnOutput, error)
}

// CommandExecutor spawns a local CLI agent harness inside a fresh per-turn isolated HOME
// and empty workspace directory with scrubbed environment variables and an injected MCP config
// pointing exclusively at /worker/mcp with the ephemeral lectern_job_* token.
type CommandExecutor struct {
	Command        string   // executed via /bin/sh -c Command
	WorkerModel    string   // reported in Git trailers
	PassthroughEnv []string // explicit env var names copied from host (e.g. GEMINI_API_KEY)
	TLSCAPath      string   // optional PEM CA bundle path exposed via SSL_CERT_FILE / LECTERN_TLS_CA
}

// ExecuteTurn creates an isolated sandbox directory, executes the configured CLI harness,
// and unconditionally deletes the sandbox directory upon exit.
func (ce *CommandExecutor) ExecuteTurn(ctx context.Context, in TurnInput) (*TurnOutput, error) {
	if strings.TrimSpace(ce.Command) == "" {
		return nil, errors.New("harness command is required")
	}
	sandboxRoot, err := os.MkdirTemp("", "lectern-sandbox-"+in.JobID+"-*")
	if err != nil {
		return nil, fmt.Errorf("create job sandbox: %w", err)
	}
	defer func() { _ = os.RemoveAll(sandboxRoot) }()
	if err := os.Chmod(sandboxRoot, 0o700); err != nil {
		return nil, err
	}

	homeDir := filepath.Join(sandboxRoot, "home")
	workDir := filepath.Join(sandboxRoot, "workspace")
	for _, d := range []string{
		homeDir,
		filepath.Join(homeDir, ".config"),
		filepath.Join(homeDir, ".cache"),
		filepath.Join(homeDir, ".local", "share"),
		workDir,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}

	mcpCfgPath := filepath.Join(sandboxRoot, "mcp.json")
	mcpDoc := map[string]any{
		"mcpServers": map[string]any{
			"lectern-worker": map[string]any{
				"type": "http",
				"url":  in.WorkerMCPURL,
				"headers": map[string]string{
					"Authorization": "Bearer " + in.EphemeralToken,
				},
			},
		},
	}
	mcpBytes, _ := json.MarshalIndent(mcpDoc, "", "  ")
	if err := os.WriteFile(mcpCfgPath, mcpBytes, 0o600); err != nil {
		return nil, err
	}

	promptPath := filepath.Join(sandboxRoot, "prompt.md")
	promptText := buildTurnPrompt(in)
	if err := os.WriteFile(promptPath, []byte(promptText), 0o600); err != nil {
		return nil, err
	}
	outJSONPath := filepath.Join(sandboxRoot, "output.json")

	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", ce.Command)
	cmd.Dir = workDir
	cmd.Env = ce.buildScrubbedEnv(homeDir, sandboxRoot, mcpCfgPath, promptPath, outJSONPath, in)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("harness failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}

	var agentJSON json.RawMessage
	if rawOut, rerr := os.ReadFile(outJSONPath); rerr == nil && json.Valid(bytes.TrimSpace(rawOut)) {
		agentJSON = append(json.RawMessage(nil), bytes.TrimSpace(rawOut)...)
	} else if trimmed := bytes.TrimSpace(stdout.Bytes()); len(trimmed) > 0 && json.Valid(trimmed) {
		agentJSON = append(json.RawMessage(nil), trimmed...)
	}

	var parsed struct {
		Summary string `json:"summary"`
	}
	if len(agentJSON) > 0 {
		_ = json.Unmarshal(agentJSON, &parsed)
	}
	model := ce.WorkerModel
	if model == "" {
		model = "cli-harness"
	}
	return &TurnOutput{
		Summary:     strings.TrimSpace(parsed.Summary),
		WorkerModel: model,
		AgentOutput: agentJSON,
	}, nil
}

func (ce *CommandExecutor) buildScrubbedEnv(homeDir, tmpRoot, mcpCfgPath, promptPath, outJSONPath string, in TurnInput) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin"
	}
	env := []string{
		"PATH=" + pathVal,
		"HOME=" + homeDir,
		"TMPDIR=" + tmpRoot,
		"XDG_CONFIG_HOME=" + filepath.Join(homeDir, ".config"),
		"XDG_CACHE_HOME=" + filepath.Join(homeDir, ".cache"),
		"XDG_DATA_HOME=" + filepath.Join(homeDir, ".local", "share"),
		"LANG=C.UTF-8",
		"LECTERN_JOB_ID=" + in.JobID,
		"LECTERN_JOB_TYPE=" + in.JobType,
		"LECTERN_PHASE=" + in.Phase,
		"LECTERN_ROLE=" + in.Role,
		"LECTERN_MCP_URL=" + in.WorkerMCPURL,
		"LECTERN_JOB_TOKEN=" + in.EphemeralToken,
		"LECTERN_MCP_CONFIG=" + mcpCfgPath,
		"LECTERN_PROMPT_FILE=" + promptPath,
		"LECTERN_OUTPUT_JSON=" + outJSONPath,
		fmt.Sprintf("LECTERN_ATTEMPT_TURN=%d", in.AttemptTurn),
	}
	if ce.TLSCAPath != "" {
		env = append(env,
			"LECTERN_TLS_CA="+ce.TLSCAPath,
			"SSL_CERT_FILE="+ce.TLSCAPath,
		)
	}
	for _, key := range ce.PassthroughEnv {
		k := strings.TrimSpace(key)
		if k == "" {
			continue
		}
		if val, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+val)
		}
	}
	return env
}

func buildTurnPrompt(in TurnInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Lectern Worker Task (%s / %s)\n\n", in.Role, in.JobType)
	fmt.Fprintf(&b, "- Job ID: `%s`\n- Phase: `%s`\n- Attempt turn: `%d`\n\n", in.JobID, in.Phase, in.AttemptTurn)
	if len(in.RetryDiagnostics) > 0 {
		diagJSON, _ := json.MarshalIndent(in.RetryDiagnostics, "", "  ")
		b.WriteString("## Tier 1 Validation Diagnostics to Repair In-Place\n\n")
		b.WriteString("Fix every `error` diagnostic below inside the existing worktree using MCP tools, verify `worktree_validate` passes, and exit:\n\n```json\n")
		b.Write(diagJSON)
		b.WriteString("\n```\n")
	} else {
		b.WriteString("Call `worktree_get_job` first via MCP to inspect the job payload and role instructions.\n")
	}
	return b.String()
}

// RunnerConfig configures the isolated worker polling and execution loop.
type RunnerConfig struct {
	ServerBaseURL     string // e.g. "https://origin-host:8081"
	WorkerID          string
	WorkerSecret      string
	Roles             []string // defaults to ["compile", "review"]
	TLSCAPath         string
	HTTPClient        *http.Client
	Executor          Executor
	PollWait          time.Duration // long-poll ?wait= duration (default 5s)
	IdleBackoff       time.Duration // sleep between empty polls or transient errors (default 500ms)
	HeartbeatInterval time.Duration // default 20s
}

// Runner polls :8081/internal/jobs/claim and drives leased jobs through Executor,
// heartbeats, in-place retry_t1 turns, and /complete or /fail transitions.
type Runner struct {
	cfg        RunnerConfig
	baseURL    string
	httpClient *http.Client
}

// NewTLSClient builds an HTTPS client trusting the system pool plus optional caFile PEM.
func NewTLSClient(caFile string) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if strings.TrimSpace(caFile) != "" {
		pemBytes, rerr := os.ReadFile(caFile)
		if rerr != nil {
			return nil, fmt.Errorf("read TLS CA %s: %w", caFile, rerr)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates found in %s", caFile)
		}
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   60 * time.Second,
	}, nil
}

// NewRunner validates config and constructs a worker Runner.
func NewRunner(cfg RunnerConfig) (*Runner, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.ServerBaseURL), "/")
	if base == "" {
		return nil, errors.New("worker server base URL is required")
	}
	if strings.TrimSpace(cfg.WorkerSecret) == "" {
		return nil, errors.New("worker secret is required")
	}
	if cfg.Executor == nil {
		return nil, errors.New("worker executor is required")
	}
	if strings.TrimSpace(cfg.WorkerID) == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "worker"
		}
		cfg.WorkerID = fmt.Sprintf("%s-%d", host, os.Getpid())
	}
	if len(cfg.Roles) == 0 {
		cfg.Roles = []string{"compile", "review"}
	}
	if cfg.PollWait <= 0 {
		cfg.PollWait = 5 * time.Second
	}
	if cfg.IdleBackoff <= 0 {
		cfg.IdleBackoff = 250 * time.Millisecond
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 20 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		var err error
		client, err = NewTLSClient(cfg.TLSCAPath)
		if err != nil {
			return nil, err
		}
	}
	return &Runner{
		cfg:        cfg,
		baseURL:    base,
		httpClient: client,
	}, nil
}

// RunOnce claims and executes at most one available job, returning handled=false when queue is empty.
func (r *Runner) RunOnce(ctx context.Context) (handled bool, err error) {
	claim, err := r.claimJob(ctx, 0)
	if err != nil || claim == nil {
		return false, err
	}
	return true, r.executeClaimedJob(ctx, claim)
}

// Run loops continuously claiming and executing jobs until ctx is canceled.
func (r *Runner) Run(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		claim, err := r.claimJob(ctx, r.cfg.PollWait)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(r.cfg.IdleBackoff):
				continue
			}
		}
		if claim == nil {
			continue
		}
		_ = r.executeClaimedJob(ctx, claim)
	}
}

func (r *Runner) claimJob(ctx context.Context, wait time.Duration) (*server.ClaimResponse, error) {
	endpoint := r.baseURL + "/internal/jobs/claim"
	if wait > 0 {
		endpoint += "?wait=" + wait.String()
	}
	body, _ := json.Marshal(server.ClaimRequest{
		WorkerID: r.cfg.WorkerID,
		Roles:    r.cfg.Roles,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.cfg.WorkerSecret)

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("claim failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out server.ClaimResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (r *Runner) executeClaimedJob(ctx context.Context, claim *server.ClaimResponse) error {
	curToken := claim.EphemeralToken
	var retryDiags []markdown.Diagnostic

	for turn := 0; ; turn++ {
		turnCtx, cancelTurn := context.WithCancel(ctx)
		hbDone := make(chan struct{})
		go func() {
			defer close(hbDone)
			ticker := time.NewTicker(r.cfg.HeartbeatInterval)
			defer ticker.Stop()
			for {
				select {
				case <-turnCtx.Done():
					return
				case <-ticker.C:
					hbResp, herr := r.sendHeartbeat(turnCtx, claim.JobID)
					if herr == nil && hbResp != nil && hbResp.Cancel {
						cancelTurn()
						return
					}
				}
			}
		}()

		turnOut, err := r.cfg.Executor.ExecuteTurn(turnCtx, TurnInput{
			JobID:            claim.JobID,
			JobType:          claim.JobType,
			Phase:            claim.Phase,
			Role:             claim.Role,
			WorkerMCPURL:     r.baseURL + "/worker/mcp",
			EphemeralToken:   curToken,
			AttemptTurn:      turn,
			RetryDiagnostics: retryDiags,
		})
		// Stop heartbeats before calling /complete or /fail so an overlapping heartbeat
		// seeing status='commit_ready' never cancels the in-flight /complete request.
		cancelTurn()
		<-hbDone

		if err != nil {
			_ = r.sendFail(context.Background(), claim.JobID, err.Error(), true)
			return err
		}

		compResp, cerr := r.sendComplete(ctx, claim.JobID, turnOut)
		if cerr != nil {
			_ = r.sendFail(context.Background(), claim.JobID, cerr.Error(), true)
			return cerr
		}
		if compResp.Outcome == "retry_t1" && compResp.EphemeralToken != "" {
			curToken = compResp.EphemeralToken
			retryDiags = compResp.Diagnostics
			continue
		}
		return nil
	}
}

func (r *Runner) sendHeartbeat(ctx context.Context, jobID string) (*server.HeartbeatResponse, error) {
	body, _ := json.Marshal(server.HeartbeatRequest{WorkerID: r.cfg.WorkerID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+"/internal/jobs/"+jobID+"/heartbeat", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.cfg.WorkerSecret)
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("heartbeat status %d", resp.StatusCode)
	}
	var out server.HeartbeatResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (r *Runner) sendComplete(ctx context.Context, jobID string, turnOut *TurnOutput) (*server.CompleteResponse, error) {
	payload := server.CompleteRequest{
		WorkerID: r.cfg.WorkerID,
	}
	if turnOut != nil {
		payload.Summary = turnOut.Summary
		payload.WorkerModel = turnOut.WorkerModel
		payload.AgentOutputJSON = turnOut.AgentOutput
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+"/internal/jobs/"+jobID+"/complete", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.cfg.WorkerSecret)
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("complete failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out server.CompleteResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (r *Runner) sendFail(ctx context.Context, jobID, errMsg string, retryable bool) error {
	body, _ := json.Marshal(server.FailRequest{
		WorkerID:  r.cfg.WorkerID,
		Error:     errMsg,
		Retryable: retryable,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+"/internal/jobs/"+jobID+"/fail", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.cfg.WorkerSecret)
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}
