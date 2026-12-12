package config

import (
	"errors"
	"testing"

	"github.com/vmysterio/algocore/internal/domain"
)

func TestFromEnv(t *testing.T) {
	t.Setenv("FYERS_APP_ID", "TESTAPP-100")
	t.Setenv("FYERS_APP_SECRET", "testsecret")
	t.Setenv("FYERS_REDIRECT_URL", "http://127.0.0.1:8080/auth/fyers/callback")
	t.Setenv("FYERS_PIN", "1357")
	t.Setenv("REDIS_ADDR", "127.0.0.1:6379")
	t.Setenv("REDIS_PASSWORD", "")
	t.Setenv("REDIS_DB", "1")
	t.Setenv("HTTP_ADDR", "127.0.0.1:8080")

	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RedisDB != 1 {
		t.Fatalf("redis db = %d", cfg.RedisDB)
	}
	if cfg.FyersPIN != "1357" {
		t.Fatal("pin was not loaded")
	}
}

func TestFromEnvRejectsRemoteHTTPRedirect(t *testing.T) {
	t.Setenv("FYERS_APP_ID", "TESTAPP-100")
	t.Setenv("FYERS_APP_SECRET", "testsecret")
	t.Setenv("FYERS_REDIRECT_URL", "http://example.com/callback")
	t.Setenv("FYERS_PIN", "1357")
	t.Setenv("REDIS_DB", "0")

	_, err := FromEnv()
	if err == nil {
		t.Fatal("expected validation error")
	}
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatal(err)
	}
}

func TestFromEnvRejectsBadPIN(t *testing.T) {
	t.Setenv("FYERS_APP_ID", "TESTAPP-100")
	t.Setenv("FYERS_APP_SECRET", "testsecret")
	t.Setenv("FYERS_REDIRECT_URL", "https://example.com/callback")
	t.Setenv("FYERS_PIN", "abcd")
	t.Setenv("REDIS_DB", "0")

	_, err := FromEnv()
	if err == nil {
		t.Fatal("expected pin error")
	}
}
