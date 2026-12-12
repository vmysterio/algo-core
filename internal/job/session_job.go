package job

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/vmysterio/algocore/internal/domain"
	"github.com/vmysterio/algocore/internal/service"
)

const (
	minSleep          = 30 * time.Second
	maxSleep          = 30 * time.Minute
	loginRetry        = 2 * time.Minute
	credentialRetry   = 15 * time.Minute
	minTransientRetry = 5 * time.Second
	maxTransientRetry = 2 * time.Minute
)

// TokenSource is the session decision used before third-party API calls.
type TokenSource interface {
	EnsureAccessToken(ctx context.Context) (service.EnsureResult, error)
}

// SessionJob keeps a Fyers access token ready for backend data fetches.
// It reuses a live access token, refreshes it while the refresh token is
// valid, and waits for interactive login when the refresh token is expired.
type SessionJob struct {
	source    TokenSource
	logger    *slog.Logger
	sleep     func(context.Context, time.Duration) error
	transient time.Duration
}

func NewSessionJob(source TokenSource, logger *slog.Logger) *SessionJob {
	if logger == nil {
		logger = slog.Default()
	}
	return &SessionJob{
		source:    source,
		logger:    logger,
		sleep:     sleep,
		transient: minTransientRetry,
	}
}

// Run maintains the session until ctx is cancelled.
func (j *SessionJob) Run(ctx context.Context) {
	j.logger.Info("fyers session job started")
	for {
		if ctx.Err() != nil {
			j.logger.Info("fyers session job stopped")
			return
		}
		delay := j.tick(ctx)
		if err := j.sleep(ctx, delay); err != nil {
			j.logger.Info("fyers session job stopped")
			return
		}
	}
}

func (j *SessionJob) tick(ctx context.Context) time.Duration {
	result, err := j.source.EnsureAccessToken(ctx)
	if err == nil {
		j.transient = minTransientRetry
		wait := time.Until(result.AccessExpiresAt) - domain.AccessRefreshLead
		if wait < minSleep {
			wait = minSleep
		}
		if wait > maxSleep {
			wait = maxSleep
		}
		j.logger.Info("fyers access token is ready", "expires_at", result.AccessExpiresAt.Format(time.RFC3339))
		return wait
	}

	switch {
	case errors.Is(err, domain.ErrLoginRequired):
		j.logger.Warn("fyers refresh token is expired; open /auth/fyers/login to sign in again")
		return loginRetry
	case errors.Is(err, domain.ErrInvalidCredentials):
		j.logger.Error("fyers pin was rejected; refresh is paused")
		return credentialRetry
	case errors.Is(err, context.Canceled):
		return minSleep
	default:
		j.logger.Error("fyers session maintenance failed", "error", err.Error())
		wait := j.transient
		j.transient *= 2
		if j.transient > maxTransientRetry {
			j.transient = maxTransientRetry
		}
		return wait
	}
}

func sleep(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
