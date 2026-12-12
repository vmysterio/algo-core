package service

import (
	"context"
	"fmt"

	"github.com/vmysterio/algocore/internal/domain"
)

// StartLogin begins the interactive Fyers login used when the refresh token
// is missing or expired. The returned URL is safe to redirect a browser to.
func (s *SessionService) StartLogin(ctx context.Context) (string, error) {
	state, err := newState()
	if err != nil {
		return "", err
	}
	if err := s.states.Put(ctx, state, stateTTL); err != nil {
		return "", err
	}
	loginURL, err := s.broker.LoginURL(state)
	if err != nil {
		return "", err
	}
	return loginURL, nil
}

// CompleteLogin exchanges the callback auth code for a new access token and
// refresh token, then stores both.
func (s *SessionService) CompleteLogin(ctx context.Context, authCode, state string) error {
	if err := domain.ValidateAuthCode(authCode); err != nil {
		return err
	}
	if err := domain.ValidateState(state); err != nil {
		return domain.ErrInvalidState
	}
	if err := s.states.Consume(ctx, state); err != nil {
		return err
	}

	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()

	pair, err := s.broker.ExchangeAuthCode(ctx, authCode)
	if err != nil {
		return fmt.Errorf("exchange fyers auth code: %w", err)
	}

	now := s.now()
	previous, err := s.load(ctx)
	if err != nil {
		return err
	}
	if _, err := s.persist(ctx, now, pair, previous); err != nil {
		return err
	}
	s.logger.Info("stored fyers session from login")
	return nil
}
