package handler

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vmysterio/algocore/internal/domain"
	"github.com/vmysterio/algocore/internal/service"
)

type fakeAuth struct {
	result    service.EnsureResult
	ensureErr error
	loginURL  string
	completed int
}

func (f *fakeAuth) EnsureAccessToken(context.Context) (service.EnsureResult, error) {
	return f.result, f.ensureErr
}

func (f *fakeAuth) StartLogin(context.Context) (string, error) {
	return f.loginURL, nil
}

func (f *fakeAuth) CompleteLogin(context.Context, string, string) error {
	f.completed++
	return nil
}

func TestStartLoginReusesReadySession(t *testing.T) {
	auth := &fakeAuth{result: service.EnsureResult{
		AccessToken:     "abcdefghijklmnopqrstuvwxyz",
		AccessExpiresAt: time.Now().Add(time.Hour),
	}}
	handler := Routes(NewAuthHandler(auth, slog.New(slog.DiscardHandler)))
	req := httptest.NewRequest(http.MethodGet, "/auth/fyers/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing cache header")
	}
	if rec.Body.String() == "" || containsToken(rec.Body.String()) {
		t.Fatalf("body = %q", rec.Body.String())
	}
}

func TestStartLoginRedirectsWhenRefreshExpired(t *testing.T) {
	auth := &fakeAuth{
		ensureErr: domain.ErrLoginRequired,
		loginURL:  "https://api-t1.fyers.in/api/v3/generate-authcode?state=abc",
	}
	handler := Routes(NewAuthHandler(auth, slog.New(slog.DiscardHandler)))
	req := httptest.NewRequest(http.MethodGet, "/auth/fyers/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get("Location") != auth.loginURL {
		t.Fatalf("location = %s", rec.Header().Get("Location"))
	}
}

func TestCallbackDoesNotEchoAuthCode(t *testing.T) {
	auth := &fakeAuth{}
	handler := Routes(NewAuthHandler(auth, slog.New(slog.DiscardHandler)))
	req := httptest.NewRequest(http.MethodGet, "/auth/fyers/callback?s=error&code=-1&auth_code=secret-code", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", rec.Code)
	}
	if containsToken(rec.Body.String()) || contains(rec.Body.String(), "secret-code") {
		t.Fatalf("body leaked callback data: %q", rec.Body.String())
	}
	if auth.completed != 0 {
		t.Fatal("declined login was completed")
	}
}

func TestCallbackRejectsBadState(t *testing.T) {
	auth := &fakeAuth{}
	auth.ensureErr = errors.New("unused")
	handler := NewAuthHandler(&callbackError{err: domain.ErrInvalidState}, slog.New(slog.DiscardHandler))
	req := httptest.NewRequest(http.MethodGet, "/auth/fyers/callback?auth_code=eyJhbGciOiJIUzI1NiJ9.payload.signature&state=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", nil)
	rec := httptest.NewRecorder()
	handler.Callback(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
}

type callbackError struct{ err error }

func (c callbackError) EnsureAccessToken(context.Context) (service.EnsureResult, error) {
	return service.EnsureResult{}, nil
}

func (c callbackError) StartLogin(context.Context) (string, error) { return "", nil }

func (c callbackError) CompleteLogin(context.Context, string, string) error { return c.err }

func containsToken(body string) bool {
	return contains(body, "abcdefghijklmnopqrstuvwxyz")
}

func contains(s, part string) bool {
	return len(part) > 0 && len(s) >= len(part) && indexOf(s, part) >= 0
}

func indexOf(s, part string) int {
	for i := 0; i+len(part) <= len(s); i++ {
		if s[i:i+len(part)] == part {
			return i
		}
	}
	return -1
}
