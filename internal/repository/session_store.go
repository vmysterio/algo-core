package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/vmysterio/algocore/internal/domain"
)

const (
	fieldAccessToken      = "access_token"
	fieldAccessExpiresAt  = "access_expires_at"
	fieldRefreshToken     = "refresh_token"
	fieldRefreshExpiresAt = "refresh_expires_at"
	fieldUpdatedAt        = "updated_at"
)

// RedisSessionStore persists a Fyers session in one Redis hash.
// The hash expires with the longer of the access and refresh lifetimes,
// so a refresh token is not kept forever and an access token is not required
// to outlive its own expiry check.
type RedisSessionStore struct {
	client *redis.Client
	prefix string
}

func NewRedisSessionStore(client *redis.Client, prefix string) (*RedisSessionStore, error) {
	if client == nil {
		return nil, fmt.Errorf("%w: redis client", domain.ErrInvalidInput)
	}
	if err := domain.ValidateKeyPrefix(prefix); err != nil {
		return nil, err
	}
	return &RedisSessionStore{client: client, prefix: prefix}, nil
}

func (s *RedisSessionStore) sessionKey() string {
	return s.prefix + ":session"
}

func (s *RedisSessionStore) Save(ctx context.Context, session domain.Session) error {
	if err := session.Validate(time.Now()); err != nil {
		return err
	}

	expiresAt := session.RefreshExpiresAt
	if session.AccessExpiresAt.After(expiresAt) {
		expiresAt = session.AccessExpiresAt
	}
	if !expiresAt.After(time.Now()) {
		return fmt.Errorf("%w: cannot save an expired session", domain.ErrInvalidInput)
	}

	fields := map[string]interface{}{
		fieldUpdatedAt: session.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
	if session.AccessToken != "" {
		fields[fieldAccessToken] = session.AccessToken
		fields[fieldAccessExpiresAt] = session.AccessExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	if session.RefreshToken != "" {
		fields[fieldRefreshToken] = session.RefreshToken
		fields[fieldRefreshExpiresAt] = session.RefreshExpiresAt.UTC().Format(time.RFC3339Nano)
	}

	_, err := s.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.HSet(ctx, s.sessionKey(), fields)
		pipe.ExpireAt(ctx, s.sessionKey(), expiresAt)
		if session.AccessToken == "" {
			pipe.HDel(ctx, s.sessionKey(), fieldAccessToken, fieldAccessExpiresAt)
		}
		if session.RefreshToken == "" {
			pipe.HDel(ctx, s.sessionKey(), fieldRefreshToken, fieldRefreshExpiresAt)
		}
		for _, key := range s.legacyKeys() {
			pipe.Del(ctx, key)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("save fyers session: %w", err)
	}
	return nil
}

func (s *RedisSessionStore) Load(ctx context.Context) (domain.Session, error) {
	data, err := s.client.HGetAll(ctx, s.sessionKey()).Result()
	if err != nil {
		return domain.Session{}, fmt.Errorf("load fyers session: %w", err)
	}
	if len(data) > 0 {
		session, err := decodeSession(data)
		if err != nil {
			return domain.Session{}, err
		}
		return session, nil
	}
	return s.loadLegacy(ctx)
}

func (s *RedisSessionStore) Delete(ctx context.Context) error {
	keys := append([]string{s.sessionKey()}, s.legacyKeys()...)
	if err := s.client.Del(ctx, keys...).Err(); err != nil {
		return fmt.Errorf("delete fyers session: %w", err)
	}
	return nil
}

func (s *RedisSessionStore) legacyKeys() []string {
	return []string{
		s.prefix + ":access_token",
		s.prefix + ":refresh_token",
		s.prefix + ":created_at",
		s.prefix + ":expires_at",
	}
}

func (s *RedisSessionStore) loadLegacy(ctx context.Context) (domain.Session, error) {
	access, accessErr := s.client.Get(ctx, s.prefix+":access_token").Result()
	refresh, refreshErr := s.client.Get(ctx, s.prefix+":refresh_token").Result()
	expiresRaw, expiresErr := s.client.Get(ctx, s.prefix+":expires_at").Result()
	if expiresErr != nil && !errors.Is(expiresErr, redis.Nil) {
		return domain.Session{}, fmt.Errorf("load fyers access expiry: %w", expiresErr)
	}

	accessMissing := errors.Is(accessErr, redis.Nil)
	refreshMissing := errors.Is(refreshErr, redis.Nil)
	if accessMissing && refreshMissing {
		if accessErr != nil && !accessMissing {
			return domain.Session{}, fmt.Errorf("load fyers access token: %w", accessErr)
		}
		if refreshErr != nil && !refreshMissing {
			return domain.Session{}, fmt.Errorf("load fyers refresh token: %w", refreshErr)
		}
		return domain.Session{}, domain.ErrNotFound
	}
	if accessErr != nil && !accessMissing {
		return domain.Session{}, fmt.Errorf("load fyers access token: %w", accessErr)
	}
	if refreshErr != nil && !refreshMissing {
		return domain.Session{}, fmt.Errorf("load fyers refresh token: %w", refreshErr)
	}

	now := time.Now()
	session := domain.Session{UpdatedAt: now}
	if access != "" && expiresErr == nil {
		expiresAt, err := parseTime(expiresRaw)
		if err != nil {
			return domain.Session{}, fmt.Errorf("%w: legacy access expiry", domain.ErrInvalidInput)
		}
		if expiresAt.After(now) && domain.ValidateToken(access) == nil {
			session.AccessToken = access
			session.AccessExpiresAt = expiresAt
		}
	}
	if refresh != "" && domain.ValidateToken(refresh) == nil {
		// Older records kept the refresh token with no expiry.
		// Assume the maximum lifetime from the moment of migration.
		// A rejected refresh call clears the session and falls back to login.
		session.RefreshToken = refresh
		session.RefreshExpiresAt = domain.RefreshExpiry(now)
	}
	if session.AccessToken == "" && session.RefreshToken == "" {
		return domain.Session{}, domain.ErrNotFound
	}
	if err := s.Save(ctx, session); err != nil {
		return session, fmt.Errorf("migrate legacy session to redis: %w", err) //to check in  future.
	}
	return session, nil
}

func decodeSession(data map[string]string) (domain.Session, error) {
	accessExpires, err := parseTime(data[fieldAccessExpiresAt])
	if err != nil && data[fieldAccessToken] != "" {
		return domain.Session{}, fmt.Errorf("%w: access expiry", domain.ErrInvalidInput)
	}
	updated, err := parseTime(data[fieldUpdatedAt])
	if err != nil {
		updated = time.Time{}
	}
	session := domain.Session{
		AccessToken:     data[fieldAccessToken],
		AccessExpiresAt: accessExpires,
		UpdatedAt:       updated,
	}
	if refresh := data[fieldRefreshToken]; refresh != "" {
		refreshExpires, err := parseTime(data[fieldRefreshExpiresAt])
		if err != nil {
			return domain.Session{}, fmt.Errorf("%w: refresh expiry", domain.ErrInvalidInput)
		}
		session.RefreshToken = refresh
		session.RefreshExpiresAt = refreshExpires
	}
	if session.AccessToken == "" && session.RefreshToken == "" {
		return domain.Session{}, domain.ErrNotFound
	}
	return session, nil
}

func parseTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, fmt.Errorf("%w: empty time", domain.ErrInvalidInput)
	}
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed, nil
	}
	return time.Parse(time.RFC3339, value)
}
