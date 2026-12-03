package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

type FyersAuthClient interface {
	GenerateLoginURL(state string) (string, error)
	ExchangeAuthCode(authCode string) (string, error)
}

type pendingLogin struct {
	CreatedAt time.Time
}

type AuthService struct {
	fyers        FyersAuthClient
	tokenManager *TokenManager

	mu     sync.Mutex
	states map[string]pendingLogin
}

func NewAuthService(
	client FyersAuthClient,
	tokenManager *TokenManager,
) *AuthService {
	return &AuthService{
		fyers:        client,
		tokenManager: tokenManager,
		states:       make(map[string]pendingLogin),
	}
}

func generateState() (string, error) {
	bytes := make([]byte, 32)

	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}

	return hex.EncodeToString(bytes), nil
}

func (s *AuthService) StartLogin() (string, error) {

	state, err := generateState()
	if err != nil {
		return "", err
	}

	loginURL, err := s.fyers.GenerateLoginURL(state)
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	s.states[state] = pendingLogin{
		CreatedAt: time.Now(),
	}
	s.mu.Unlock()

	return loginURL, nil
}

func (s *AuthService) CompleteLogin(
	ctx context.Context,
	authCode string,
	state string,
) error {
	if strings.TrimSpace(authCode) == "" {
		return errors.New("Authosization code is missing")
	}

	if strings.TrimSpace(state) == "" {
		return errors.New("OAuth state is missing")
	}

	s.mu.Lock()
	pending, exists := s.states[state]

	if exists {
		delete(s.states, state)
	}
	s.mu.Unlock()

	if !exists {
		return errors.New("invalid or already used OAuth state")
	}

	if time.Since(pending.CreatedAt) > 10*time.Minute {
		return errors.New("OAuth login session expired")
	}

	rawResponse, err := s.fyers.ExchangeAuthCode(authCode)
	if err != nil {
		return fmt.Errorf("authorization failed: %w", err)
	}

	if err := s.tokenManager.ParseAndSave(
		ctx,
		rawResponse,
	); err != nil {
		return err
	}

	return nil
}

// BuildCallbackURL is not required by the handler;
// it can be useful when validating configured callback URLs.
func BuildCallbackURL(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}
