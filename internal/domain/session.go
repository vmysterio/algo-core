package domain

import (
	"fmt"
	"time"
)

// Session is the stored Fyers credential set.
// The PIN is never part of a session.
type Session struct {
	AccessToken      string
	AccessExpiresAt  time.Time
	RefreshToken     string
	RefreshExpiresAt time.Time
	UpdatedAt        time.Time
}

// TokenPair is what the Fyers auth endpoints return.
// RefreshToken is empty when Fyers does not rotate it.
type TokenPair struct {
	AccessToken  string
	RefreshToken string
}

// AccessUsable reports whether the access token is still inside its hard lifetime.
func (s Session) AccessUsable(now time.Time) bool {
	return s.AccessToken != "" && s.AccessExpiresAt.After(now)
}

// AccessNeedsRefresh reports whether the access token is missing, expired,
// or inside the lead window where a refresh should be attempted.
func (s Session) AccessNeedsRefresh(now time.Time, lead time.Duration) bool {
	if !s.AccessUsable(now) {
		return true
	}
	if lead <= 0 {
		return false
	}
	return s.AccessExpiresAt.Sub(now) <= lead
}

// RefreshUsable reports whether the refresh token can still be presented to Fyers.
func (s Session) RefreshUsable(now time.Time) bool {
	return s.RefreshToken != "" && s.RefreshExpiresAt.After(now)
}

// Validate checks stored token shape and that expiries are still in the future.
// A session may hold only a refresh token while the access token is being renewed.
func (s Session) Validate(now time.Time) error {
	if s.AccessToken == "" && s.RefreshToken == "" {
		return fmt.Errorf("%w: empty session", ErrInvalidInput)
	}
	if s.AccessToken != "" {
		if err := ValidateToken(s.AccessToken); err != nil {
			return fmt.Errorf("access token: %w", err)
		}
		if !s.AccessExpiresAt.After(now) {
			return fmt.Errorf("%w: access token expiry is not in the future", ErrInvalidInput)
		}
	}
	if s.RefreshToken == "" {
		return nil
	}
	if err := ValidateToken(s.RefreshToken); err != nil {
		return fmt.Errorf("refresh token: %w", err)
	}
	if !s.RefreshExpiresAt.After(now) {
		return fmt.Errorf("%w: refresh token expiry is not in the future", ErrInvalidInput)
	}
	return nil
}
