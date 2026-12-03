package config

import (
	"fmt"
	"log"
	"os"

	"github.com/joho/godotenv"
)

type Config struct {
	FyersAppID       string
	FyersAppSecret   string
	FyersRedirectURL string

	RedisAddr     string
	RedisPassword string
	RedisDB       int
}

func LoadConfig() (*Config, error) {
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, reading from the system environment")
	}

	cfg := &Config{
		FyersAppID:       os.Getenv("FYERS_APP_ID"),
		FyersAppSecret:   os.Getenv("FYERS_APP_SECRET"),
		FyersRedirectURL: os.Getenv("FYERS_REDIRECT_URL"),
		RedisAddr:        getEnv("REDIS_ADDR", "localhost:6379"),
		RedisPassword:    os.Getenv("REDIS_PASSWORD"),
		RedisDB:          0,
	}

	if cfg.FyersAppID == "" {
		return nil, fmt.Errorf("FYERS_APP_ID is missing")
	}

	if cfg.FyersAppSecret == "" {
		return nil, fmt.Errorf("FYERS_APP_SECRET is missing")
	}

	if cfg.FyersRedirectURL == "" {
		return nil, fmt.Errorf("FYERS_REDIRECT_URL is missing")
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	value := os.Getenv(key)

	if value == "" {
		return fallback
	}

	return value
}
