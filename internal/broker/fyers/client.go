package fyers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vmysterio/algocore/internal/domain"
)

const (
	loginURL   = "https://api-t1.fyers.in/api/v3/generate-authcode"
	authURL    = "https://api-t1.fyers.in/api/v3/validate-authcode"
	refreshURL = "https://api-t1.fyers.in/api/v3/validate-refresh-token"
	fyersHost  = "api-t1.fyers.in"

	maxResponseBytes = 64 * 1024
	requestTimeout   = 10 * time.Second
)

// Client talks to the Fyers auth endpoints.
// The app secret is hashed at construction and is not retained.
type Client struct {
	appID       string
	appIDHash   string
	redirectURL string
	http        *http.Client
	loginURL    string
	authURL     string
	refreshURL  string
}

type tokenRequest struct {
	GrantType    string `json:"grant_type"`
	AppIDHash    string `json:"appIdHash"`
	Code         string `json:"code,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Pin          string `json:"pin,omitempty"`
}

type tokenResponse struct {
	Status       string `json:"s"`
	Code         int    `json:"code"`
	Message      string `json:"message"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// NewClient builds a Fyers auth client.
// httpClient may be nil.
func NewClient(appID, appSecret, redirectURL string, httpClient *http.Client) (*Client, error) {
	if err := domain.ValidateAppID(appID); err != nil {
		return nil, fmt.Errorf("fyers app id: %w", err)
	}
	if err := domain.ValidateSecret(appSecret); err != nil {
		return nil, fmt.Errorf("fyers app secret: %w", err)
	}
	if err := domain.ValidateRedirectURL(redirectURL); err != nil {
		return nil, fmt.Errorf("fyers redirect url: %w", err)
	}

	sum := sha256.Sum256([]byte(appID + ":" + appSecret))
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: requestTimeout + 2*time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &Client{
		appID:       appID,
		appIDHash:   hex.EncodeToString(sum[:]),
		redirectURL: redirectURL,
		http:        httpClient,
		loginURL:    loginURL,
		authURL:     authURL,
		refreshURL:  refreshURL,
	}, nil
}

// LoginURL returns the browser URL that starts a Fyers login.
// state must be the unguessable value this service stored for the attempt.
func (c *Client) LoginURL(state string) (string, error) {
	if err := domain.ValidateState(state); err != nil {
		return "", err
	}

	u, err := url.Parse(c.loginURL)
	if err != nil {
		return "", fmt.Errorf("%w: login url", domain.ErrUpstream)
	}
	if u.Scheme != "https" || u.Hostname() != fyersHost {
		return "", fmt.Errorf("%w: refusing non-fyers login url", domain.ErrUpstream)
	}

	query := u.Query()
	query.Set("client_id", c.appID)
	query.Set("redirect_uri", c.redirectURL)
	query.Set("response_type", "code")
	query.Set("state", state)
	u.RawQuery = query.Encode()
	return u.String(), nil
}

// ExchangeAuthCode trades an authorization code for an access token and,
// when Fyers still issues one, a refresh token.
func (c *Client) ExchangeAuthCode(ctx context.Context, authCode string) (domain.TokenPair, error) {
	if err := domain.ValidateAuthCode(authCode); err != nil {
		return domain.TokenPair{}, err
	}
	return c.post(ctx, c.authURL, "exchange", tokenRequest{
		GrantType: "authorization_code",
		AppIDHash: c.appIDHash,
		Code:      authCode,
	})
}

// RefreshAccessToken requests a new access token with a live refresh token and PIN.
func (c *Client) RefreshAccessToken(ctx context.Context, refreshToken, pin string) (domain.TokenPair, error) {
	if err := domain.ValidateToken(refreshToken); err != nil {
		return domain.TokenPair{}, fmt.Errorf("refresh token: %w", err)
	}
	if err := domain.ValidatePIN(pin); err != nil {
		return domain.TokenPair{}, err
	}
	return c.post(ctx, c.refreshURL, "refresh", tokenRequest{
		GrantType:    "refresh_token",
		AppIDHash:    c.appIDHash,
		RefreshToken: refreshToken,
		Pin:          pin,
	})
}

func (c *Client) post(ctx context.Context, endpoint, flow string, payload tokenRequest) (domain.TokenPair, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	body, err := json.Marshal(payload)
	if err != nil {
		return domain.TokenPair{}, fmt.Errorf("%w: encode request", domain.ErrUpstream)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return domain.TokenPair{}, fmt.Errorf("%w: build request", domain.ErrUpstream)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return domain.TokenPair{}, fmt.Errorf("%w: request failed", domain.ErrUpstream)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return domain.TokenPair{}, fmt.Errorf("%w: read response", domain.ErrUpstream)
	}
	if len(raw) > maxResponseBytes {
		return domain.TokenPair{}, fmt.Errorf("%w: response too large", domain.ErrUpstream)
	}

	var parsed tokenResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return domain.TokenPair{}, classify(flow, resp.StatusCode, 0, "")
	}
	if parsed.Status != "ok" || resp.StatusCode >= 400 {
		return domain.TokenPair{}, classify(flow, resp.StatusCode, parsed.Code, parsed.Message)
	}
	if err := domain.ValidateToken(parsed.AccessToken); err != nil {
		return domain.TokenPair{}, fmt.Errorf("%w: access token missing", domain.ErrUpstream)
	}
	if parsed.RefreshToken != "" {
		if err := domain.ValidateToken(parsed.RefreshToken); err != nil {
			parsed.RefreshToken = ""
		}
	}
	return domain.TokenPair{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
	}, nil
}

func classify(flow string, status, code int, message string) error {
	lower := strings.ToLower(strings.TrimSpace(message))
	safe := safeMessage(message)

	if flow == "refresh" {
		switch {
		case strings.Contains(lower, "pin"):
			return annotated(domain.ErrInvalidCredentials, safe)
		case status == http.StatusNotFound || status == http.StatusGone || status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden:
			return annotated(domain.ErrLoginRequired, safe)
		case code == -501 || strings.Contains(lower, "refresh") || strings.Contains(lower, "expired"):
			return annotated(domain.ErrLoginRequired, safe)
		}
	}

	if status >= 500 || status == 0 {
		return annotated(domain.ErrUpstream, safe)
	}
	if status >= 400 {
		return annotated(domain.ErrUpstream, safe)
	}
	return annotated(domain.ErrUpstream, safe)
}

func annotated(base error, safe string) error {
	if safe == "" {
		return base
	}
	return fmt.Errorf("%w: %s", base, safe)
}

func safeMessage(message string) string {
	message = strings.TrimSpace(message)
	if message == "" || len(message) > 120 {
		return ""
	}
	for _, r := range message {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == ' ' {
			continue
		}
		return ""
	}
	return message
}
