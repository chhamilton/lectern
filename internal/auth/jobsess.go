package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chhamilton/lectern/internal/markdown"
)

// JobTokenPrefix identifies ephemeral per-lease worker MCP tokens.
const JobTokenPrefix = "lectern_job_"

// Worker MCP roles.
const (
	RoleCompiler     = "compiler"
	RoleReviewer     = "reviewer"
	RoleConsolidator = "consolidator"
)

// DefaultMaxToolCalls bounds worker MCP tool invocations per leased turn.
const DefaultMaxToolCalls = 80

// ErrToolBudgetExceeded signals that a leased worker turn exhausted its MCP tool-call budget.
var ErrToolBudgetExceeded = errors.New("worker tool-call budget exceeded")

// JobSession binds an ephemeral lectern_job_* token to one leased job, role, worktree, and deadline.
type JobSession struct {
	TokenHash        string
	JobID            string
	WorkerID         string
	Role             string // "compiler" | "reviewer" | "consolidator"
	WorktreePath     string
	Deadline         time.Time
	MaxToolCalls     int
	ToolCalls        atomic.Int32
	TaintedUntrusted atomic.Bool
	rawMu            sync.RWMutex
	rawReads         map[string]struct{}
}

// RecordRawRead records a canonical raw/ path read by this leased session via read_raw_source.
func (s *JobSession) RecordRawRead(cleanPath string) {
	if s == nil || cleanPath == "" {
		return
	}
	s.rawMu.Lock()
	if s.rawReads == nil {
		s.rawReads = make(map[string]struct{})
	}
	s.rawReads[cleanPath] = struct{}{}
	s.rawMu.Unlock()
}

// ReadRawPaths returns a copy of the canonical raw/ paths read by this leased session.
func (s *JobSession) ReadRawPaths() map[string]struct{} {
	if s == nil {
		return nil
	}
	s.rawMu.RLock()
	defer s.rawMu.RUnlock()
	if len(s.rawReads) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(s.rawReads))
	for p := range s.rawReads {
		out[p] = struct{}{}
	}
	return out
}

// MarkTaintedUntrusted records that this leased session read a non-owner_trusted raw/ source.
func (s *JobSession) MarkTaintedUntrusted() {
	if s != nil {
		s.TaintedUntrusted.Store(true)
	}
}

// IsTaintedUntrusted reports whether this leased session read any non-owner_trusted raw/ source.
func (s *JobSession) IsTaintedUntrusted() bool {
	return s != nil && s.TaintedUntrusted.Load()
}

// CanMutate reports whether the session role is permitted to call mutating worktree tools.
func (s *JobSession) CanMutate() bool {
	if s == nil {
		return false
	}
	return s.Role == RoleCompiler || s.Role == RoleConsolidator
}

// ConsumeToolCall increments the session tool counter and checks the per-lease budget.
func (s *JobSession) ConsumeToolCall() (remaining int, err error) {
	maxCalls := s.MaxToolCalls
	if maxCalls <= 0 {
		maxCalls = DefaultMaxToolCalls
	}
	used := int(s.ToolCalls.Add(1))
	if used > maxCalls {
		return 0, ErrToolBudgetExceeded
	}
	return maxCalls - used, nil
}

// RemainingToolCalls returns remaining tool calls without incrementing the counter.
func (s *JobSession) RemainingToolCalls() int {
	maxCalls := s.MaxToolCalls
	if maxCalls <= 0 {
		maxCalls = DefaultMaxToolCalls
	}
	rem := maxCalls - int(s.ToolCalls.Load())
	if rem < 0 {
		return 0
	}
	return rem
}

// JobSessionStore manages active in-memory ephemeral worker MCP tokens.
type JobSessionStore struct {
	Now     func() time.Time
	mu      sync.RWMutex
	byHash  map[string]*JobSession
	byJobID map[string]string // jobID -> tokenHash
}

// NewJobSessionStore creates an empty in-memory ephemeral worker session store.
func NewJobSessionStore() *JobSessionStore {
	return &JobSessionStore{
		Now:     time.Now,
		byHash:  make(map[string]*JobSession),
		byJobID: make(map[string]string),
	}
}

func (s *JobSessionStore) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Mint issues a fresh 256-bit lectern_job_* token for jobID, atomically revoking any prior token for jobID.
func (s *JobSessionStore) Mint(jobID, workerID, role, worktreePath string, deadline time.Time, maxToolCalls int) (string, *JobSession, error) {
	if jobID == "" {
		return "", nil, errors.New("jobID is required")
	}
	if role != RoleCompiler && role != RoleReviewer && role != RoleConsolidator {
		return "", nil, fmt.Errorf("invalid worker role %q", role)
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, fmt.Errorf("generate job token: %w", err)
	}
	token := JobTokenPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	hash := markdown.SHA256Hex([]byte(token))
	if maxToolCalls <= 0 {
		maxToolCalls = DefaultMaxToolCalls
	}
	sess := &JobSession{
		TokenHash:    hash,
		JobID:        jobID,
		WorkerID:     workerID,
		Role:         role,
		WorktreePath: worktreePath,
		Deadline:     deadline,
		MaxToolCalls: maxToolCalls,
	}

	s.mu.Lock()
	if prevHash, ok := s.byJobID[jobID]; ok {
		delete(s.byHash, prevHash)
	}
	s.byHash[hash] = sess
	s.byJobID[jobID] = hash
	s.mu.Unlock()

	return token, sess, nil
}

// Verify resolves a raw lectern_job_* token to its active JobSession, pruning expired entries.
func (s *JobSessionStore) Verify(rawToken string) (*JobSession, error) {
	if !strings.HasPrefix(rawToken, JobTokenPrefix) {
		return nil, ErrUnauthorized
	}
	hash := markdown.SHA256Hex([]byte(rawToken))
	now := s.now()

	s.mu.RLock()
	sess, ok := s.byHash[hash]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrUnauthorized
	}
	if !now.Before(sess.Deadline) {
		s.RevokeHash(hash)
		return nil, ErrUnauthorized
	}
	return sess, nil
}

// RevokeForJob immediately invalidates any active ephemeral token bound to jobID.
func (s *JobSessionStore) RevokeForJob(jobID string) {
	s.mu.Lock()
	if h, ok := s.byJobID[jobID]; ok {
		delete(s.byHash, h)
		delete(s.byJobID, jobID)
	}
	s.mu.Unlock()
}

// IsJobTainted reports whether the active ephemeral session for jobID read any non-owner_trusted raw/ source.
func (s *JobSessionStore) IsJobTainted(jobID string) bool {
	s.mu.RLock()
	h, ok := s.byJobID[jobID]
	var sess *JobSession
	if ok {
		sess = s.byHash[h]
	}
	s.mu.RUnlock()
	return sess.IsTaintedUntrusted()
}

// JobRawReads returns a copy of canonical raw/ paths read by the active ephemeral session for jobID.
func (s *JobSessionStore) JobRawReads(jobID string) map[string]struct{} {
	s.mu.RLock()
	h, ok := s.byJobID[jobID]
	var sess *JobSession
	if ok {
		sess = s.byHash[h]
	}
	s.mu.RUnlock()
	return sess.ReadRawPaths()
}

// RevokeHash invalidates a specific token hash if still active.
func (s *JobSessionStore) RevokeHash(hash string) {
	s.mu.Lock()
	if sess, ok := s.byHash[hash]; ok {
		delete(s.byHash, hash)
		if s.byJobID[sess.JobID] == hash {
			delete(s.byJobID, sess.JobID)
		}
	}
	s.mu.Unlock()
}
