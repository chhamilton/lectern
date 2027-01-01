package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/chhamilton/lectern/internal/markdown"
)

// Harness preset identifiers for CommandExecutor.Harness.
const (
	HarnessCustom = "custom"
	HarnessAgy    = "agy"
)

// DefaultMaxHarnessOutputBytes caps captured stdout and stderr per worker turn (2 MiB each)
// so a misbehaving or prompt-injected CLI process cannot OOM-kill lectern worker.
const DefaultMaxHarnessOutputBytes = 2 << 20

const reviewerVerdictJSONSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["verdict", "summary"],
  "properties": {
    "verdict": {
      "type": "string",
      "enum": ["approve", "escalate_human"]
    },
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["severity", "issue"],
        "properties": {
          "severity": { "type": "string", "enum": ["blocker", "warn"] },
          "path": { "type": "string" },
          "issue": { "type": "string" }
        }
      }
    },
    "summary": { "type": "string" }
  }
}`

const compilerSummaryJSONSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["summary"],
  "properties": {
    "summary": { "type": "string" }
  }
}`

// allowedAgyAuthFilenames restricts copyMinimalAgyAuthFiles to credential/account token files,
// preventing arbitrary top-level host files (such as GEMINI.md, settings.json, or mcp_config.json)
// from leaking into the worker's isolated HOME/.gemini directory.
var allowedAgyAuthFilenames = map[string]bool{
	"oauth_creds.json":              true,
	"google_accounts.json":          true,
	"accounts.json":                 true,
	"credentials.json":              true,
	"auth.json":                     true,
	"installation_id":               true,
	"jetski-standalone-oauth-token": true,
}

var allowedAgyCLIAuthFilenames = map[string]bool{
	"antigravity-oauth-token-unified":         true,
	"antigravity-oauth-token-unified-session": true,
	"jetski_state.pbtxt":                      true,
}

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

// cappedBuffer implements io.Writer while retaining at most max bytes in memory.
type cappedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func newCappedBuffer(maxBytes int) *cappedBuffer {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHarnessOutputBytes
	}
	return &cappedBuffer{max: maxBytes}
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := c.max - c.buf.Len()
	if rem <= 0 {
		c.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
		c.truncated = true
	}
	_, _ = c.buf.Write(p)
	return origLen, nil
}

func (c *cappedBuffer) Bytes() []byte  { return c.buf.Bytes() }
func (c *cappedBuffer) String() string { return c.buf.String() }

// CommandExecutor spawns a local CLI agent harness inside a fresh per-turn isolated HOME
// and empty workspace directory with scrubbed environment variables, bounded output buffers,
// and harness-native MCP + non-interactive tool-permission configs scoped solely to lectern-worker.
type CommandExecutor struct {
	Harness        string   // "" / "custom" (uses Command) or "agy" (first-class Antigravity CLI preset)
	Command        string   // executed via /bin/sh -c Command when set
	AgyBinary      string   // binary name/path when Harness == "agy" (defaults to "agy")
	AgyAuthDir     string   // optional directory containing minimal .gemini auth token files (never plugins/skills/rules)
	AgyModel       string   // optional --model flag passed to agy
	AgyEffort      string   // optional --effort flag passed to agy
	WorkerModel    string   // reported in Git trailers
	PassthroughEnv []string // explicit env var names copied from host (e.g. GEMINI_API_KEY)
	TLSCAPath      string   // optional PEM CA bundle path exposed via SSL_CERT_FILE / LECTERN_TLS_CA
	MaxOutputBytes int      // max bytes retained for stdout and stderr (defaults to 2 MiB)
}

// ExecuteTurn creates an isolated sandbox directory, writes generic + agy-native MCP and
// non-interactive permission configs, runs the configured CLI harness, and wipes the sandbox on exit.
func (ce *CommandExecutor) ExecuteTurn(ctx context.Context, in TurnInput) (*TurnOutput, error) {
	harness := strings.ToLower(strings.TrimSpace(ce.Harness))
	if harness == "" {
		harness = HarnessCustom
	}
	if harness != HarnessCustom && harness != HarnessAgy {
		return nil, fmt.Errorf("unsupported worker harness preset %q (expected %q or %q)", ce.Harness, HarnessCustom, HarnessAgy)
	}
	if harness == HarnessCustom && strings.TrimSpace(ce.Command) == "" {
		return nil, errors.New("harness command is required (set --harness-cmd or --harness=agy)")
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
	agyCfgDir := filepath.Join(homeDir, ".gemini", "config")
	agyCLIDir := filepath.Join(homeDir, ".gemini", "antigravity-cli")
	for _, d := range []string{
		homeDir,
		filepath.Join(homeDir, ".config"),
		filepath.Join(homeDir, ".cache"),
		filepath.Join(homeDir, ".local", "share"),
		agyCfgDir,
		agyCLIDir,
		workDir,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}

	if strings.TrimSpace(ce.AgyAuthDir) != "" {
		if err := copyMinimalAgyAuthFiles(ce.AgyAuthDir, filepath.Join(homeDir, ".gemini")); err != nil {
			return nil, err
		}
	}

	// 1. Generic LECTERN_MCP_CONFIG (<sandboxRoot>/mcp.json).
	mcpCfgPath := filepath.Join(sandboxRoot, "mcp.json")
	genericMCP := map[string]any{
		"mcpServers": map[string]any{
			"lectern-worker": map[string]any{
				"type":      "http",
				"url":       in.WorkerMCPURL,
				"serverUrl": in.WorkerMCPURL,
				"headers": map[string]string{
					"Authorization": "Bearer " + in.EphemeralToken,
				},
			},
		},
	}
	mcpBytes, _ := json.MarshalIndent(genericMCP, "", "  ")
	if err := os.WriteFile(mcpCfgPath, mcpBytes, 0o600); err != nil {
		return nil, err
	}

	// 2. Harness-native $HOME/.gemini/config/mcp_config.json (strictly lectern-worker only).
	agyMCPPath := filepath.Join(agyCfgDir, "mcp_config.json")
	agyMCPDoc := map[string]any{
		"mcpServers": map[string]any{
			"lectern-worker": map[string]any{
				"url":       in.WorkerMCPURL,
				"serverUrl": in.WorkerMCPURL,
				"disabled":  false,
				"headers": map[string]string{
					"Authorization": "Bearer " + in.EphemeralToken,
				},
			},
		},
	}
	agyMCPBytes, _ := json.MarshalIndent(agyMCPDoc, "", "  ")
	if err := os.WriteFile(agyMCPPath, agyMCPBytes, 0o600); err != nil {
		return nil, err
	}

	// 3. Harness-native $HOME/.gemini/antigravity-cli/settings.json enforcing non-interactive
	// tool approval exclusively for mcp_tool(lectern-worker/*) while denying local shell/file/URL tools.
	agySettingsPath := filepath.Join(agyCLIDir, "settings.json")
	agySettingsDoc := map[string]any{
		"permissions": map[string]any{
			"allow": []string{
				"mcp_tool(lectern-worker/*)",
			},
			"deny": []string{
				"command(*)",
				"read_file(*)",
				"write_file(*)",
				"edit_file(*)",
				"read_url(*)",
			},
		},
	}
	agySettingsBytes, _ := json.MarshalIndent(agySettingsDoc, "", "  ")
	if err := os.WriteFile(agySettingsPath, agySettingsBytes, 0o600); err != nil {
		return nil, err
	}

	promptPath := filepath.Join(sandboxRoot, "prompt.md")
	promptText := buildTurnPrompt(in)
	if err := os.WriteFile(promptPath, []byte(promptText), 0o600); err != nil {
		return nil, err
	}
	schemaPath := filepath.Join(sandboxRoot, "reviewer_schema.json")
	if err := os.WriteFile(schemaPath, []byte(reviewerVerdictJSONSchema), 0o600); err != nil {
		return nil, err
	}
	compSchemaPath := filepath.Join(sandboxRoot, "compiler_schema.json")
	if err := os.WriteFile(compSchemaPath, []byte(compilerSummaryJSONSchema), 0o600); err != nil {
		return nil, err
	}
	outJSONPath := filepath.Join(sandboxRoot, "output.json")

	var cmd *exec.Cmd
	if strings.TrimSpace(ce.Command) != "" {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", ce.Command)
	} else {
		agyBin := strings.TrimSpace(ce.AgyBinary)
		if agyBin == "" {
			agyBin = "agy"
		}
		activeSchema := compSchemaPath
		if in.Role == "reviewer" {
			activeSchema = schemaPath
		}
		args := []string{
			"--print",
			"--input-format", "text",
			"--mode", "auto",
			"--sandbox",
			"--disable-slash-commands",
			"--settings", agySettingsPath,
		}
		if m := strings.TrimSpace(ce.AgyModel); m != "" {
			args = append(args, "--model", m)
		}
		if eff := strings.TrimSpace(ce.AgyEffort); eff != "" {
			args = append(args, "--effort", eff)
		}
		args = append(args, "--output-format", "json", "--json-schema", activeSchema)
		cmd = exec.CommandContext(ctx, agyBin, args...)
		cmd.Stdin = strings.NewReader(promptText)
	}
	cmd.Dir = workDir
	cmd.Env = ce.buildScrubbedEnv(homeDir, sandboxRoot, mcpCfgPath, agySettingsPath, schemaPath, promptPath, outJSONPath, in)

	stdout := newCappedBuffer(ce.MaxOutputBytes)
	stderr := newCappedBuffer(ce.MaxOutputBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("harness failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}

	var agentJSON json.RawMessage
	if rawOut, rerr := os.ReadFile(outJSONPath); rerr == nil && json.Valid(bytes.TrimSpace(rawOut)) {
		agentJSON = unwrapHarnessJSON(bytes.TrimSpace(rawOut))
	} else if !stdout.truncated {
		if trimmed := bytes.TrimSpace(stdout.Bytes()); len(trimmed) > 0 && json.Valid(trimmed) {
			agentJSON = unwrapHarnessJSON(trimmed)
		}
	}

	var parsed struct {
		Summary  string `json:"summary"`
		Response string `json:"response"`
	}
	if len(agentJSON) > 0 {
		_ = json.Unmarshal(agentJSON, &parsed)
	}
	summaryText := strings.TrimSpace(parsed.Summary)
	if summaryText == "" && strings.TrimSpace(parsed.Response) != "" {
		summaryText = strings.Join(strings.Fields(parsed.Response), " ")
		if len(summaryText) > 200 {
			summaryText = summaryText[:200]
		}
	}
	model := strings.TrimSpace(ce.WorkerModel)
	if model == "" || (harness == HarnessAgy && model == "cli-harness") {
		if harness == HarnessAgy {
			if m := strings.TrimSpace(ce.AgyModel); m != "" {
				model = "agy/" + m
			} else {
				model = "agy"
			}
		} else {
			model = "cli-harness"
		}
	}
	return &TurnOutput{
		Summary:     summaryText,
		WorkerModel: model,
		AgentOutput: agentJSON,
	}, nil
}

// copyMinimalAgyAuthFiles copies only explicitly allowlisted regular non-symlink credential files from srcDir
// (and its non-symlink antigravity-cli/ subdirectory) into dstGeminiDir (or dstGeminiDir/antigravity-cli/)
// while strictly excluding config/, plugins/, skills/, rules/, caches, databases, and arbitrary host files.
func copyMinimalAgyAuthFiles(srcDir, dstGeminiDir string) error {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return fmt.Errorf("read agy auth seed dir %s: %w", srcDir, err)
	}
	dstCLIDir := filepath.Join(dstGeminiDir, "antigravity-cli")
	copyToCLI := func(srcPath, name, rel string) error {
		if err := os.MkdirAll(dstCLIDir, 0o700); err != nil {
			return err
		}
		data, rerr := markdown.ReadRegularFile(srcPath, rel)
		if rerr != nil {
			return fmt.Errorf("read agy auth file %s: %w", rel, rerr)
		}
		return os.WriteFile(filepath.Join(dstCLIDir, name), data, 0o600)
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || ent.Type()&fs.ModeSymlink != 0 {
			continue
		}
		lower := strings.ToLower(name)
		srcPath := filepath.Join(srcDir, name)
		if allowedAgyAuthFilenames[lower] {
			data, rerr := markdown.ReadRegularFile(srcPath, name)
			if rerr != nil {
				return fmt.Errorf("read agy auth file %s: %w", name, rerr)
			}
			if err := os.WriteFile(filepath.Join(dstGeminiDir, name), data, 0o600); err != nil {
				return err
			}
		} else if allowedAgyCLIAuthFilenames[lower] {
			if err := copyToCLI(srcPath, name, name); err != nil {
				return err
			}
		}
	}

	cliSrcDir := filepath.Join(srcDir, "antigravity-cli")
	if info, lerr := os.Lstat(cliSrcDir); lerr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		cliEntries, rerr := os.ReadDir(cliSrcDir)
		if rerr != nil {
			return fmt.Errorf("read agy cli auth dir %s: %w", cliSrcDir, rerr)
		}
		for _, ent := range cliEntries {
			name := ent.Name()
			if ent.IsDir() || ent.Type()&fs.ModeSymlink != 0 {
				continue
			}
			lower := strings.ToLower(name)
			if !allowedAgyCLIAuthFilenames[lower] && lower != "installation_id" {
				continue
			}
			if err := copyToCLI(filepath.Join(cliSrcDir, name), name, filepath.Join("antigravity-cli", name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// unwrapHarnessJSON normalizes CLI JSON envelopes (e.g. {"response":"{...}"} or {"result":{...}})
// when an agent CLI wraps structured schema output inside an outer metadata object.
func unwrapHarnessJSON(raw []byte) json.RawMessage {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return append(json.RawMessage(nil), raw...)
	}
	if _, hasVerdict := obj["verdict"]; hasVerdict {
		return append(json.RawMessage(nil), raw...)
	}
	for _, key := range []string{"response", "result", "output"} {
		inner, ok := obj[key]
		if !ok || len(inner) == 0 {
			continue
		}
		trimmed := bytes.TrimSpace(inner)
		if len(trimmed) > 0 && trimmed[0] == '{' && json.Valid(trimmed) {
			return append(json.RawMessage(nil), trimmed...)
		}
		var innerStr string
		if json.Unmarshal(trimmed, &innerStr) == nil {
			strBytes := bytes.TrimSpace([]byte(innerStr))
			if len(strBytes) > 0 && strBytes[0] == '{' && json.Valid(strBytes) {
				return append(json.RawMessage(nil), strBytes...)
			}
		}
	}
	return append(json.RawMessage(nil), raw...)
}

func (ce *CommandExecutor) buildScrubbedEnv(homeDir, tmpRoot, mcpCfgPath, agySettingsPath, schemaPath, promptPath, outJSONPath string, in TurnInput) []string {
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
		"LECTERN_AGY_SETTINGS=" + agySettingsPath,
		"LECTERN_REVIEW_SCHEMA=" + schemaPath,
		"LECTERN_PROMPT_FILE=" + promptPath,
		"LECTERN_OUTPUT_JSON=" + outJSONPath,
		fmt.Sprintf("LECTERN_ATTEMPT_TURN=%d", in.AttemptTurn),
	}
	if ce.TLSCAPath != "" {
		env = append(env,
			"LECTERN_TLS_CA="+ce.TLSCAPath,
			"SSL_CERT_FILE="+ce.TLSCAPath,
			"NODE_EXTRA_CA_CERTS="+ce.TLSCAPath,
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
		b.WriteString("Call `worktree_get_job` first via MCP to inspect the job metadata and role instructions.\n")
	}
	return b.String()
}
