package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vmysterio/algocore/internal/repository"
)

type fyersTokenResponse struct {
	Status       string `json:"s"`
	Code         int    `json:"code"`
	Message      string `json:"message"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type TokenManager struct {
	repository repository.TokenRepository
}

func NewTokenManager(
	repo repository.TokenRepository,
) *TokenManager {
	return &TokenManager{
		repository: repo,
	}
}

func (m *TokenManager) ParseAndSave(
	ctx context.Context,
	rawResponse string,
) error {
	var response fyersTokenResponse

	if err := json.Unmarshal(
		[]byte(rawResponse),
		&response,
	); err != nil {
		return fmt.Errorf("failed to parse FYERS response: %w", err)
	}

	if response.Status != "ok" {
		return fmt.Errorf(
			"FYERS authentication failed: code=%d message=%s",
			response.Code,
			response.Message,
		)
	}

	if response.AccessToken == "" {
		return errors.New("FYERS access token is missing")
	}

	now := time.Now()

	ist := time.FixedZone("IST", 5*60*60+30*60)
	nowIST := now.In(ist)

	expiry := time.Date(
		now.Year(),
		now.Month(),
		now.Day(),
		6, 30, 0, 0,
		ist,
	)

	if !nowIST.Before(expiry) {
		expiry = expiry.Add(24 * time.Hour)
	}

	token := repository.Token{
		AccessToken:  response.AccessToken,
		RefreshToken: response.RefreshToken,
		CreatedAt:    now.Format(time.RFC3339),
		ExpiresAt:    expiry.Format(time.RFC3339),
	}

	if err := m.repository.Save(ctx, token); err != nil {
		return fmt.Errorf("failed to persist token: %w", err)
	}

	return nil
}

func (m *TokenManager) GetAccessToken(
	ctx context.Context,
) (string, error) {

	token, err := m.repository.Load(ctx)
	if err != nil {
		return "", err
	}

	expiry, err := time.Parse(time.RFC3339, token.ExpiresAt)
	if err != nil {
		return "", fmt.Errorf("invalid token expiry: %w", err)
	}

	if !time.Now().Before(expiry) {
		return "", errors.New("Fyers access token has expired")
	}

	return token.AccessToken, nil
}

func (m *TokenManager) GetRefreshToken(
	ctx context.Context,
) (string, error) {
	return m.repository.LoadRefreshToken(ctx)
}
