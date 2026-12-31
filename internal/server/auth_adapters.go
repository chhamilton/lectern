package server

import (
	"context"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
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
	return &web.ReviewDetail{
		ReviewItem:       toWebReviewItem(d.ReviewSummary),
		BaseCommit:       d.BaseCommit,
		ReviewCommit:     d.ReviewCommit,
		ReviewerSummary:  d.ReviewerSummary,
		ReviewerFindings: d.ReviewerFindings,
		T1Diagnostics:    d.T1Diagnostics,
		UnifiedDiff:      d.UnifiedDiff,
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
