package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

type Token struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	CreatedAt    string `json:"created_at"`
	ExpiresAt    string `json:"expires_at"`
}

type TokenRepository interface {
	Save(ctx context.Context, token Token) error
	Load(ctx context.Context) (Token, error)
	LoadRefreshToken(ctx context.Context) (string, error)
}

type RedisTokenRepository struct {
	client *redis.Client
	prefix string
}

func NewRedisTokenRepository(
	client *redis.Client,
	prefix string,
) *RedisTokenRepository {
	return &RedisTokenRepository{
		client: client,
		prefix: prefix,
	}
}

func (r *RedisTokenRepository) accessKey() string {
	return r.prefix + ":access_token"
}

func (r *RedisTokenRepository) refreshKey() string {
	return r.prefix + ":refresh_token"
}

func (r *RedisTokenRepository) createdKey() string {
	return r.prefix + ":created_at"
}

func (r *RedisTokenRepository) expiresKey() string {
	return r.prefix + ":expires_at"
}

func (r *RedisTokenRepository) Save(
	ctx context.Context,
	token Token,
) error {
	expiry, err := time.Parse(time.RFC3339, token.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid token expiry: %w", err)
	}

	ttl := time.Until(expiry)

	if ttl <= 0 {
		return errors.New("cannot save an already expired token")
	}

	_, err = r.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		// Access token expires automatically.
		pipe.Set(ctx, r.accessKey(), token.AccessToken, ttl)

		pipe.Set(ctx, r.createdKey(), token.CreatedAt, ttl)
		pipe.Set(ctx, r.expiresKey(), token.ExpiresAt, ttl)

		// Refresh token has a separate lifecycle.
		if token.RefreshToken != "" {
			pipe.Set(ctx, r.refreshKey(), token.RefreshToken, 0)
		} else {
			pipe.Del(ctx, r.refreshKey())
		}

		return nil
	})

	if err != nil {
		return fmt.Errorf("failed to Save token in Redis: %w", err)
	}

	return nil
}

func (r *RedisTokenRepository) Load(
	ctx context.Context,
) (Token, error) {
	var token Token

	accessToken, err := r.client.Get(ctx, r.accessKey()).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return token, errors.New("access token not found or expired")
		}
		return token, fmt.Errorf("failed to load access token: %w", err)
	}

	refreshToken, err := r.client.Get(ctx, r.accessKey()).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return token, fmt.Errorf("failed to load refresh token: %w", err)
	}

	createdAt, err := r.client.Get(ctx, r.createdKey()).Result()
	if err != nil {
		return token, fmt.Errorf("failed to load token creation time: %w", err)
	}

	expiresAt, err := r.client.Get(ctx, r.expiresKey()).Result()
	if err != nil {
		return token, fmt.Errorf("failed to load token expiry time: %w", err)
	}

	token = Token{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		CreatedAt:    createdAt,
		ExpiresAt:    expiresAt,
	}

	return token, nil
}

func (r *RedisTokenRepository) LoadRefreshToken(
	ctx context.Context,
) (string, error) {

	token, err := r.client.Get(
		ctx,
		r.refreshKey(),
	).Result()

	if errors.Is(err, redis.Nil) {
		return "", errors.New("refresh token not found")
	}

	if err != nil {
		return "", fmt.Errorf("failed to load refresh token: %w", err)
	}

	return token, nil
}
