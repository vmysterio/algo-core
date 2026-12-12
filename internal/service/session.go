package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/vmysterio/algocore/internal/domain"
)

const stateTTL = 10 * time.Minute

// Broker is the Fyers auth API used by the session service.
type Broker interface {
	LoginURL(state string) (string, error)
	ExchangeAuthCode(ctx context.Context, authCode string) (domain.TokenPair, error)
	RefreshAccessToken(ctx context.Context, refreshToken, pin string) (domain.TokenPair, error)
}

// SessionStore persists access and refresh tokens.
type SessionStore interface {
	Load(ctx context.Context) (domain.Session, error)
	Save(ctx context.Context, session domain.Session) error
	Delete(ctx context.Context) error
}

// StateStore persists one-time OAuth state.
type StateStore interface {
	Put(ctx context.Context, state string, ttl time.Duration) error
	Consume(ctx context.Context, state string) error
}

// EnsureResult is a usable access token and the time it stops being valid.
type EnsureResult struct {
	AccessToken     string
	AccessExpiresAt time.Time
	Refreshed       bool
}

// SessionService decides whether to reuse, refresh, or replace a Fyers session.
type SessionService struct {
	broker   Broker
	sessions SessionStore
	states   StateStore
	pin      string
	now      func() time.Time
	logger   *slog.Logger

	mu               chan struct{}
	lastWarn         time.Time
	skipRefreshUntil time.Time
	skipRefreshErr   error
}

func NewSessionService(broker Broker, sessions SessionStore, states StateStore, pin string, logger *slog.Logger) (*SessionService, error) {
	if broker == nil || sessions == nil || states == nil {
		return nil, fmt.Errorf("%w: session dependencies", domain.ErrInvalidInput)
	}
	if err := domain.ValidatePIN(pin); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &SessionService{
		broker:   broker,
		sessions: sessions,
		states:   states,
		pin:      pin,
		now:      time.Now,
		logger:   logger,
		mu:       make(chan struct{}, 1),
	}, nil
}

// EnsureAccessToken returns a stored access token when it is still valid.
// Inside the lead window, or after expiry, it uses a live refresh token.
// An expired or rejected refresh token returns ErrLoginRequired.
// A transient Fyers failure keeps serving an access token that has not reached
// its hard expiry.
func (s *SessionService) EnsureAccessToken(ctx context.Context) (EnsureResult, error) {
	if err := s.lock(ctx); err != nil {
		return EnsureResult{}, err
	}
	defer s.unlock()
	return s.ensure(ctx)
}

func (s *SessionService) ensure(ctx context.Context) (EnsureResult, error) {
	now := s.now()
	session, err := s.load(ctx)
	if err != nil {
		return EnsureResult{}, err
	}

	if !session.AccessNeedsRefresh(now, domain.AccessRefreshLead) {
		return resultFrom(session, false), nil
	}
	if now.Before(s.skipRefreshUntil) {
		if session.AccessUsable(now) {
			return resultFrom(session, false), nil
		}
		if s.skipRefreshErr != nil {
			return EnsureResult{}, s.skipRefreshErr
		}
	}

	if session.RefreshUsable(now) {
		refreshed, refreshErr := s.refresh(ctx, now, session)
		if refreshErr == nil {
			s.clearRefreshPause()
			return refreshed, nil
		}
		if errors.Is(refreshErr, domain.ErrInvalidInput) {
			refreshErr = domain.ErrLoginRequired
		}
		if errors.Is(refreshErr, domain.ErrLoginRequired) {
			if session.AccessUsable(now) {
				s.pauseRefresh(session.AccessExpiresAt, domain.ErrLoginRequired)
				s.warn(now, "fyers refresh token was rejected; using the current access token", refreshErr)
				return resultFrom(session, false), nil
			}
			if delErr := s.sessions.Delete(ctx); delErr != nil {
				s.logger.Error("delete rejected fyers session", "error", delErr.Error())
			}
			s.clearRefreshPause()
			return EnsureResult{}, refreshErr
		}
		if session.AccessUsable(now) {
			s.pauseRefresh(session.AccessExpiresAt, refreshErr)
			s.warn(now, "fyers refresh failed; using the current access token", refreshErr)
			return resultFrom(session, false), nil
		}
		pause := 5 * time.Second
		if errors.Is(refreshErr, domain.ErrInvalidCredentials) {
			pause = 15 * time.Minute
		}
		s.pauseRefresh(now.Add(pause), refreshErr)
		return EnsureResult{}, refreshErr
	}

	if session.AccessUsable(now) {
		return resultFrom(session, false), nil
	}
	if session.RefreshToken != "" || session.AccessToken != "" {
		if delErr := s.sessions.Delete(ctx); delErr != nil {
			s.logger.Error("delete expired fyers session", "error", delErr.Error())
		}
	}
	return EnsureResult{}, domain.ErrLoginRequired
}

func (s *SessionService) refresh(ctx context.Context, now time.Time, session domain.Session) (EnsureResult, error) {
	pair, err := s.broker.RefreshAccessToken(ctx, session.RefreshToken, s.pin)
	if err != nil {
		return EnsureResult{}, err
	}
	updated, err := s.persist(ctx, now, pair, session)
	if err != nil {
		return EnsureResult{}, err
	}
	s.logger.Info("refreshed fyers access token", "expires_at", updated.AccessExpiresAt.Format(time.RFC3339))
	return resultFrom(updated, true), nil
}

func (s *SessionService) load(ctx context.Context) (domain.Session, error) {
	session, err := s.sessions.Load(ctx)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.Session{}, nil
		}
		return domain.Session{}, err
	}
	return session, nil
}

func (s *SessionService) persist(ctx context.Context, now time.Time, pair domain.TokenPair, previous domain.Session) (domain.Session, error) {
	refreshToken, refreshExpiry := resolveRefresh(now, pair, previous)
	session := domain.Session{
		AccessToken:      pair.AccessToken,
		AccessExpiresAt:  domain.NextAccessExpiry(now),
		RefreshToken:     refreshToken,
		RefreshExpiresAt: refreshExpiry,
		UpdatedAt:        now,
	}
	if err := session.Validate(now); err != nil {
		return domain.Session{}, err
	}
	if err := s.sessions.Save(ctx, session); err != nil {
		return domain.Session{}, err
	}
	return session, nil
}

func resolveRefresh(now time.Time, pair domain.TokenPair, previous domain.Session) (string, time.Time) {
	switch {
	case pair.RefreshToken == "":
		return previous.RefreshToken, previous.RefreshExpiresAt
	case pair.RefreshToken != previous.RefreshToken || previous.RefreshExpiresAt.IsZero():
		return pair.RefreshToken, domain.RefreshExpiry(now)
	default:
		return pair.RefreshToken, previous.RefreshExpiresAt
	}
}

func resultFrom(session domain.Session, refreshed bool) EnsureResult {
	return EnsureResult{
		AccessToken:     session.AccessToken,
		AccessExpiresAt: session.AccessExpiresAt,
		Refreshed:       refreshed,
	}
}

func (s *SessionService) lock(ctx context.Context) error {
	select {
	case s.mu <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *SessionService) unlock() {
	<-s.mu
}

func (s *SessionService) pauseRefresh(until time.Time, err error) {
	s.skipRefreshUntil = until
	s.skipRefreshErr = err
}

func (s *SessionService) clearRefreshPause() {
	s.skipRefreshUntil = time.Time{}
	s.skipRefreshErr = nil
}

func (s *SessionService) warn(now time.Time, message string, err error) {
	if !s.lastWarn.IsZero() && now.Sub(s.lastWarn) < time.Minute {
		return
	}
	s.lastWarn = now
	s.logger.Warn(message, "error", err.Error())
}

func newState() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate oauth state: %w", err)
	}
	state := hex.EncodeToString(buf)
	if err := domain.ValidateState(state); err != nil {
		return "", err
	}
	return state, nil
}
