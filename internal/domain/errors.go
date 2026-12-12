package domain

import "errors"

var (
	// ErrNotFound means no Fyers session is stored.
	ErrNotFound = errors.New("fyers session not found")

	// ErrLoginRequired means a stored refresh token cannot be used and the
	// interactive Fyers login flow has to issue a new access and refresh token.
	ErrLoginRequired = errors.New("fyers login required")

	// ErrInvalidInput means caller input failed validation.
	ErrInvalidInput = errors.New("invalid input")

	// ErrInvalidCredentials means Fyers rejected the configured PIN.
	ErrInvalidCredentials = errors.New("fyers credentials rejected")

	// ErrInvalidState means the OAuth state is missing, unknown, or already used.
	ErrInvalidState = errors.New("invalid oauth state")

	// ErrUpstream means Fyers could not be reached or returned an unexpected response.
	ErrUpstream = errors.New("fyers request failed")
)
