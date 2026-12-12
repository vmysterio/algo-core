package config

import (
	"fmt"
	"os"
	"strconv"

	"github.com/joho/godotenv"
	"github.com/vmysterio/algocore/internal/domain"
)

const (
	defaultRedisAddr = "127.0.0.1:6379"
	defaultHTTPAddr  = "127.0.0.1:8080"
	defaultRedisDB   = 0
)

// Config is the process configuration.
// Secret fields must not be logged or returned in API responses.
type Config struct {
	FyersAppID       string
	FyersAppSecret   string
	FyersRedirectURL string
	FyersPIN         string

	RedisAddr     string
	RedisPassword string
	RedisDB       int

	HTTPAddr string
}

// Load reads a local .env file when one is present, then reads the environment.
// A missing .env file is not an error. Variables already set in the environment win.
func Load() (*Config, error) {
	if err := godotenv.Load(); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("load env file: %w", err)
	}
	return FromEnv()
}

// FromEnv validates the current process environment.
func FromEnv() (*Config, error) {
	cfg := &Config{
		FyersAppID:       os.Getenv("FYERS_APP_ID"),
		FyersAppSecret:   os.Getenv("FYERS_APP_SECRET"),
		FyersRedirectURL: os.Getenv("FYERS_REDIRECT_URL"),
		FyersPIN:         os.Getenv("FYERS_PIN"),
		RedisAddr:        getenv("REDIS_ADDR", defaultRedisAddr),
		RedisPassword:    os.Getenv("REDIS_PASSWORD"),
		HTTPAddr:         getenv("HTTP_ADDR", defaultHTTPAddr),
	}

	db, err := parseRedisDB(getenv("REDIS_DB", strconv.Itoa(defaultRedisDB)))
	if err != nil {
		return nil, err
	}
	cfg.RedisDB = db

	if err := validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validate(cfg *Config) error {
	checks := []struct {
		name string
		err  error
	}{
		{"FYERS_APP_ID", domain.ValidateAppID(cfg.FyersAppID)},
		{"FYERS_APP_SECRET", domain.ValidateSecret(cfg.FyersAppSecret)},
		{"FYERS_REDIRECT_URL", domain.ValidateRedirectURL(cfg.FyersRedirectURL)},
		{"FYERS_PIN", domain.ValidatePIN(cfg.FyersPIN)},
		{"REDIS_ADDR", domain.ValidateRedisAddr(cfg.RedisAddr)},
		{"HTTP_ADDR", domain.ValidateRedisAddr(cfg.HTTPAddr)},
	}
	for _, check := range checks {
		if check.err != nil {
			return fmt.Errorf("%s: %w", check.name, check.err)
		}
	}
	// Redis password is cuurently empty.
	if err := validateSecretField("REDIS_PASSWORD", cfg.RedisPassword, true); err != nil {
		return err
	}
	return nil
}

func validateSecretField(name, value string, optional bool) error {
	if value == "" {
		if optional {
			return nil
		}
		return fmt.Errorf("%s is missing", name)
	}
	if len(value) > 256 {
		return fmt.Errorf("%s: %w", name, domain.ErrInvalidInput)
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("%s: %w", name, domain.ErrInvalidInput)
		}
	}
	return nil
}

func parseRedisDB(raw string) (int, error) {
	db, err := strconv.Atoi(raw)
	if err != nil || db < 0 || db > 15 {
		return 0, fmt.Errorf("REDIS_DB: %w", domain.ErrInvalidInput)
	}
	return db, nil
}

func getenv(key, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	return value
}
