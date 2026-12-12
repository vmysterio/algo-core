package handler

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/vmysterio/algocore/internal/domain"
	"github.com/vmysterio/algocore/internal/service"
)

// Authenticator is the login and token flow exposed over HTTP.
type Authenticator interface {
	EnsureAccessToken(ctx context.Context) (service.EnsureResult, error)
	StartLogin(ctx context.Context) (string, error)
	CompleteLogin(ctx context.Context, authCode, state string) error
}

// AuthHandler serves the interactive Fyers login that the session job uses
// when a refresh token is no longer accepted.
type AuthHandler struct {
	auth   Authenticator
	logger *slog.Logger
}

func NewAuthHandler(auth Authenticator, logger *slog.Logger) *AuthHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuthHandler{auth: auth, logger: logger}
}

// Routes registers the login endpoints and applies response hardening.
func Routes(h *AuthHandler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/fyers/login", h.StartLogin)
	mux.HandleFunc("GET /auth/fyers/callback", h.Callback)
	return secureHeaders(mux)
}

// StartLogin reuses a valid access token, refreshes it when the refresh token
// is still live, and only then redirects the browser to Fyers.
func (h *AuthHandler) StartLogin(w http.ResponseWriter, r *http.Request) {
	result, err := h.auth.EnsureAccessToken(r.Context())
	if err == nil && result.AccessToken != "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "FYERS session is ready.\n")
		return
	}
	if err != nil && !errors.Is(err, domain.ErrLoginRequired) && !errors.Is(err, domain.ErrInvalidCredentials) {
		h.logger.Error("fyers session check failed", "error", err.Error())
		http.Error(w, "FYERS is unavailable", http.StatusBadGateway)
		return
	}
	if err != nil && errors.Is(err, domain.ErrInvalidCredentials) {
		h.logger.Error("fyers pin was rejected; starting interactive login")
	}

	loginURL, err := h.auth.StartLogin(r.Context())
	if err != nil {
		h.logger.Error("start fyers login failed", "error", err.Error())
		http.Error(w, "Unable to start FYERS login", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, loginURL, http.StatusFound)
}

// Callback completes login after Fyers redirects back with an auth code.
func (h *AuthHandler) Callback(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if declined(query.Get("s"), query.Get("error")) {
		h.logger.Warn("fyers login was declined", "code", safeCode(query.Get("code")))
		http.Error(w, "FYERS authentication failed", http.StatusUnauthorized)
		return
	}

	authCode := query.Get("auth_code")
	state := query.Get("state")
	if len(query["auth_code"]) > 1 || len(query["state"]) > 1 {
		http.Error(w, "Invalid FYERS callback", http.StatusBadRequest)
		return
	}

	if err := h.auth.CompleteLogin(r.Context(), authCode, state); err != nil {
		h.logger.Warn("fyers callback failed", "error", err.Error())
		status := http.StatusUnauthorized
		if errors.Is(err, domain.ErrInvalidInput) {
			status = http.StatusBadRequest
		}
		if errors.Is(err, domain.ErrUpstream) {
			status = http.StatusBadGateway
		}
		http.Error(w, "FYERS authentication failed", status)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "FYERS authentication successful. Token stored.\n")
}

func declined(status, oauthError string) bool {
	return status == "error" || oauthError != ""
}

func safeCode(code string) string {
	if code == "" || len(code) > 8 {
		return ""
	}
	if _, err := strconv.Atoi(code); err != nil {
		return ""
	}
	return code
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		next.ServeHTTP(w, r)
	})
}
