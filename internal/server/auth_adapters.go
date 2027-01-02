package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/consolidate"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/web"
)

type stateOIDCStoreAdapter struct {
	db *state.DB
}

func (a *stateOIDCStoreAdapter) CreateSession(ctx context.Context, subject, email string, ttl time.Duration) (string, string, error) {
	raw, rec, err := a.db.CreateSession(ctx, subject, email, ttl)
	if err != nil {
		return "", "", err
	}
	return raw, rec.CSRFToken, nil
}

func (a *stateOIDCStoreAdapter) VerifySession(ctx context.Context, rawToken string) (*auth.SessionView, error) {
	rec, err := a.db.VerifySession(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	exp, _ := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
	return &auth.SessionView{
		Subject:   rec.Subject,
		Email:     rec.Email,
		CSRFToken: rec.CSRFToken,
		ExpiresAt: exp,
	}, nil
}

func (a *stateOIDCStoreAdapter) DeleteSession(ctx context.Context, rawToken string) error {
	return a.db.DeleteSession(ctx, rawToken)
}

func (a *stateOIDCStoreAdapter) CreateOIDCTransaction(ctx context.Context, rawState, nonce, codeVerifier, authReqQuery, rawCookieBindToken string, ttl time.Duration) error {
	return a.db.CreateOIDCTransaction(ctx, rawState, nonce, codeVerifier, authReqQuery, rawCookieBindToken, ttl)
}

func (a *stateOIDCStoreAdapter) ConsumeOIDCTransaction(ctx context.Context, rawState, rawCookieBindToken string) (*auth.OIDCTxView, error) {
	tx, err := a.db.ConsumeOIDCTransaction(ctx, rawState, rawCookieBindToken)
	if err != nil {
		return nil, err
	}
	return &auth.OIDCTxView{
		Nonce:        tx.Nonce,
		CodeVerifier: tx.CodeVerifier,
		AuthReqQuery: tx.AuthReqJSON,
	}, nil
}

type webReviewAdapter struct {
	coord *Coordinator
}

func (w *webReviewAdapter) ListReviews(ctx context.Context) ([]web.ReviewItem, error) {
	list, err := w.coord.ListReviews(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]web.ReviewItem, 0, len(list))
	for _, r := range list {
		out = append(out, toWebReviewItem(r))
	}
	return out, nil
}

func (w *webReviewAdapter) GetReviewDiff(ctx context.Context, jobID string) (*web.ReviewDetail, error) {
	d, err := w.coord.GetReviewDiff(ctx, jobID)
	if err != nil {
		return nil, err
	}
	files := make([]web.ReviewFileSnapshot, 0, len(d.Files))
	for _, f := range d.Files {
		files = append(files, web.ReviewFileSnapshot{
			Path:        f.Path,
			OldPath:     f.OldPath,
			ChangeType:  f.ChangeType,
			BaseRaw:     f.BaseRaw,
			ProposedRaw: f.ProposedRaw,
			Oversized:   f.Oversized,
		})
	}
	return &web.ReviewDetail{
		ReviewItem:       toWebReviewItem(d.ReviewSummary),
		BaseCommit:       d.BaseCommit,
		ReviewCommit:     d.ReviewCommit,
		ReviewerSummary:  d.ReviewerSummary,
		ReviewerFindings: d.ReviewerFindings,
		T1Diagnostics:    d.T1Diagnostics,
		PRComments:       d.PRComments,
		UnifiedDiff:      d.UnifiedDiff,
		Files:            files,
	}, nil
}

func (w *webReviewAdapter) ApproveReview(ctx context.Context, jobID, actor string) error {
	_, err := w.coord.ApproveReviewJob(ctx, jobID, actor)
	return err
}

func (w *webReviewAdapter) RejectReview(ctx context.Context, jobID, actor, reason string) error {
	_, err := w.coord.RejectReviewJob(ctx, jobID, actor, reason)
	return err
}

func (w *webReviewAdapter) ReviseReview(ctx context.Context, jobID, actor, comment, path string, line int) error {
	return w.ReviseReviewBatch(ctx, jobID, actor, comment, path, line, nil)
}

func (w *webReviewAdapter) ReviseReviewBatch(ctx context.Context, jobID, actor, comment, path string, line int, items []web.ReviewCommentInput) error {
	batch := make([]ReviseCommentItem, 0, len(items))
	for _, it := range items {
		batch = append(batch, ReviseCommentItem{
			Path:    it.Path,
			Line:    it.Line,
			Comment: it.Comment,
		})
	}
	_, err := w.coord.ReviseReviewJob(ctx, jobID, actor, ReviseReviewRequest{
		Comment:  comment,
		Path:     path,
		Line:     line,
		Comments: batch,
	})
	if err == nil {
		return nil
	}
	msg := w.coord.redactHostPaths(err.Error())
	if errors.Is(err, ErrInvalidReviewInput) {
		return fmt.Errorf("%w: %s", web.ErrReviewInvalidInput, msg)
	}
	if errors.Is(err, state.ErrNotFound) {
		return fmt.Errorf("%w: %s", state.ErrNotFound, msg)
	}
	if errors.Is(err, ErrInvalidReviewState) || errors.Is(err, state.ErrInvalidTransition) {
		return fmt.Errorf("%w: %s", web.ErrReviewConflict, msg)
	}
	return errors.New(msg)
}

func toWebReviewItem(r ReviewSummary) web.ReviewItem {
	return web.ReviewItem{
		ChangeID:        r.ChangeID,
		JobType:         r.JobType,
		Status:          r.Status,
		SubmittedBy:     r.SubmittedBy,
		Provider:        r.Provider,
		EffectiveTrust:  r.EffectiveTrust,
		Summary:         r.Summary,
		ReviewNotes:     r.ReviewNotes,
		PRNumber:        r.PRNumber,
		PRBranch:        r.PRBranch,
		PRURL:           r.PRURL,
		PRRevisionCount: r.PRRevisionCount,
		TargetPaths:     r.TargetPaths,
	}
}

type webConsolidationAdapter struct {
	planner *consolidate.Planner
	db      *state.DB
	nowFn   func() time.Time
}

func (a *webConsolidationAdapter) TriggerConsolidation(ctx context.Context, force bool) (string, int, error) {
	res, err := a.planner.Run(ctx, force)
	if err != nil {
		return "", 0, err
	}
	now := time.Now().UTC()
	if a.nowFn != nil {
		now = a.nowFn().UTC()
	}
	_ = a.db.SetSyncState(ctx, state.SyncKeyLastConsolidationRunAt, state.FormatTimestamp(now))
	return res.Status, len(res.SpawnedJobIDs), nil
}

func (a *webConsolidationAdapter) ListConsolidationBatches(ctx context.Context, limit int) ([]state.ConsolidationBatch, error) {
	if a.planner != nil {
		_, _, _, _ = a.planner.EvaluateRunningBatches(ctx)
	}
	return a.db.ListConsolidationBatches(ctx, limit)
}

func (a *webConsolidationAdapter) ListQuarantinedTargets(ctx context.Context) ([]state.ConsolidationTargetFailure, error) {
	return a.db.ListQuarantinedTargets(ctx)
}

func (a *webConsolidationAdapter) UnquarantineTarget(ctx context.Context, targetKey string) error {
	_, err := a.db.ClearConsolidationQuarantine(ctx, targetKey)
	return err
}

type webJobAdminAdapter struct {
	coord *Coordinator
}

func (a *webJobAdminAdapter) RequeueFailedJob(ctx context.Context, jobID, actor string) error {
	_, err := a.coord.RequeueFailedJob(ctx, jobID, actor)
	if err == nil {
		return nil
	}
	msg := a.coord.redactHostPaths(err.Error())
	if errors.Is(err, state.ErrNotFound) {
		return fmt.Errorf("%w: %s", state.ErrNotFound, msg)
	}
	if errors.Is(err, state.ErrLeaseConflict) {
		return fmt.Errorf("%w: %s", web.ErrJobConflict, msg)
	}
	return errors.New(msg)
}
