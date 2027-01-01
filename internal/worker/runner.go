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
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/workerapi"
)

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
	IdleBackoff       time.Duration // sleep between empty polls or transient errors (default 250ms)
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
	} else {
		normalized := make([]string, 0, len(cfg.Roles))
		for _, r := range cfg.Roles {
			nr := strings.ToLower(strings.TrimSpace(r))
			switch nr {
			case "compile", "compiler", "review", "reviewer", "consolidate", "consolidator":
				normalized = append(normalized, nr)
			default:
				return nil, fmt.Errorf("invalid worker role %q (expected compile, review, or consolidator)", r)
			}
		}
		cfg.Roles = normalized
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
			log.Printf("worker claim error: %v", err)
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
		log.Printf("worker claimed job=%s type=%s phase=%s role=%s", claim.JobID, claim.JobType, claim.Phase, claim.Role)
		if err := r.executeClaimedJob(ctx, claim); err != nil {
			log.Printf("worker job=%s phase=%s failed: %v", claim.JobID, claim.Phase, err)
		} else {
			log.Printf("worker job=%s phase=%s completed", claim.JobID, claim.Phase)
		}
	}
}

func (r *Runner) claimJob(ctx context.Context, wait time.Duration) (*workerapi.ClaimResponse, error) {
	path := "/internal/jobs/claim"
	if wait > 0 {
		path += "?wait=" + wait.String()
	}
	var out workerapi.ClaimResponse
	status, err := r.postControlJSON(ctx, path, workerapi.ClaimRequest{
		WorkerID: r.cfg.WorkerID,
		Roles:    r.cfg.Roles,
	}, &out)
	if err != nil || status == http.StatusNoContent {
		return nil, err
	}
	return &out, nil
}

func (r *Runner) executeClaimedJob(ctx context.Context, claim *workerapi.ClaimResponse) error {
	curToken := claim.EphemeralToken
	var retryDiags []markdown.Diagnostic

	for turn := 0; ; turn++ {
		turnCtx, cancelTurn := context.WithCancel(ctx)
		var canceledByServer atomic.Bool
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
						canceledByServer.Store(true)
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
			InitialContext:   claim.InitialContext,
		})
		// Stop heartbeats before calling /complete or /fail so an overlapping heartbeat
		// seeing status='commit_ready' never cancels the in-flight /complete request.
		cancelTurn()
		<-hbDone

		if err != nil {
			if !canceledByServer.Load() && ctx.Err() == nil {
				if ferr := r.sendFail(context.Background(), claim.JobID, err.Error(), true); ferr != nil {
					log.Printf("worker job=%s sendFail error: %v", claim.JobID, ferr)
				}
			}
			return err
		}

		compResp, cerr := r.sendComplete(ctx, claim.JobID, turnOut)
		if cerr != nil {
			if !canceledByServer.Load() && ctx.Err() == nil {
				if ferr := r.sendFail(context.Background(), claim.JobID, cerr.Error(), true); ferr != nil {
					log.Printf("worker job=%s sendFail error: %v", claim.JobID, ferr)
				}
			}
			return cerr
		}
		if compResp.Outcome == workerapi.OutcomeRetryT1 && compResp.EphemeralToken != "" {
			curToken = compResp.EphemeralToken
			retryDiags = compResp.Diagnostics
			log.Printf("worker job=%s retrying T1 (turn=%d diagnostics=%d)", claim.JobID, turn+1, len(retryDiags))
			continue
		}
		return nil
	}
}

func (r *Runner) sendHeartbeat(ctx context.Context, jobID string) (*workerapi.HeartbeatResponse, error) {
	var out workerapi.HeartbeatResponse
	if _, err := r.postControlJSON(ctx, "/internal/jobs/"+url.PathEscape(jobID)+"/heartbeat", workerapi.HeartbeatRequest{WorkerID: r.cfg.WorkerID}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (r *Runner) sendComplete(ctx context.Context, jobID string, turnOut *TurnOutput) (*workerapi.CompleteResponse, error) {
	payload := workerapi.CompleteRequest{WorkerID: r.cfg.WorkerID}
	if turnOut != nil {
		payload.Summary = turnOut.Summary
		payload.WorkerModel = turnOut.WorkerModel
		payload.AgentOutputJSON = turnOut.AgentOutput
	}
	var out workerapi.CompleteResponse
	if _, err := r.postControlJSON(ctx, "/internal/jobs/"+url.PathEscape(jobID)+"/complete", payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (r *Runner) sendFail(ctx context.Context, jobID, errMsg string, retryable bool) error {
	_, err := r.postControlJSON(ctx, "/internal/jobs/"+url.PathEscape(jobID)+"/fail", workerapi.FailRequest{
		WorkerID:  r.cfg.WorkerID,
		Error:     errMsg,
		Retryable: retryable,
	}, nil)
	return err
}

func (r *Runner) postControlJSON(ctx context.Context, path string, reqBody any, respDst any) (int, error) {
	body, err := json.Marshal(reqBody)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.cfg.WorkerSecret)

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNoContent {
		return resp.StatusCode, nil
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, fmt.Errorf("POST %s failed (%d): %s", path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if respDst != nil {
		if err := json.NewDecoder(resp.Body).Decode(respDst); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}
