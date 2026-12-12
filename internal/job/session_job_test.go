package job

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/vmysterio/algocore/internal/domain"
	"github.com/vmysterio/algocore/internal/service"
)

type sourceFunc func(context.Context) (service.EnsureResult, error)

func (f sourceFunc) EnsureAccessToken(ctx context.Context) (service.EnsureResult, error) {
	return f(ctx)
}

func TestTickCapsWaitAndRetriesLogin(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	ready := NewSessionJob(sourceFunc(func(context.Context) (service.EnsureResult, error) {
		return service.EnsureResult{AccessExpiresAt: time.Now().Add(6 * time.Hour)}, nil
	}), logger)
	if got := ready.tick(context.Background()); got != maxSleep {
		t.Fatalf("ready wait = %s", got)
	}

	needsLogin := NewSessionJob(sourceFunc(func(context.Context) (service.EnsureResult, error) {
		return service.EnsureResult{}, domain.ErrLoginRequired
	}), logger)
	if got := needsLogin.tick(context.Background()); got != loginRetry {
		t.Fatalf("login wait = %s", got)
	}

	badPIN := NewSessionJob(sourceFunc(func(context.Context) (service.EnsureResult, error) {
		return service.EnsureResult{}, domain.ErrInvalidCredentials
	}), logger)
	if got := badPIN.tick(context.Background()); got != credentialRetry {
		t.Fatalf("pin wait = %s", got)
	}
}

func TestTickBacksOffTransientErrors(t *testing.T) {
	j := NewSessionJob(sourceFunc(func(context.Context) (service.EnsureResult, error) {
		return service.EnsureResult{}, domain.ErrUpstream
	}), slog.New(slog.DiscardHandler))
	first := j.tick(context.Background())
	second := j.tick(context.Background())
	if first != minTransientRetry || second != 2*minTransientRetry {
		t.Fatalf("backoff = %s then %s", first, second)
	}
}
