package repository

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/vmysterio/algocore/internal/domain"
)

// consumeState atomically reads and deletes an OAuth state key.
var consumeState = redis.NewScript(`
if redis.call("GET", KEYS[1]) == false then
  return 0
end
redis.call("DEL", KEYS[1])
return 1
`)

// RedisStateStore keeps one-time OAuth state values with a short TTL.
type RedisStateStore struct {
	client *redis.Client
	prefix string
}

func NewRedisStateStore(client *redis.Client, prefix string) (*RedisStateStore, error) {
	if client == nil {
		return nil, fmt.Errorf("%w: redis client", domain.ErrInvalidInput)
	}
	if err := domain.ValidateKeyPrefix(prefix); err != nil {
		return nil, err
	}
	return &RedisStateStore{client: client, prefix: prefix}, nil
}

func (s *RedisStateStore) key(state string) (string, error) {
	if err := domain.ValidateState(state); err != nil {
		return "", err
	}
	return s.prefix + ":oauth:" + state, nil
}

// Put stores state until ttl elapses. A second login attempt uses a new state.
func (s *RedisStateStore) Put(ctx context.Context, state string, ttl time.Duration) error {
	if ttl <= 0 || ttl > 30*time.Minute {
		return fmt.Errorf("%w: oauth state ttl", domain.ErrInvalidInput)
	}
	key, err := s.key(state)
	if err != nil {
		return err
	}
	ok, err := s.client.SetNX(ctx, key, "1", ttl).Result()
	if err != nil {
		return fmt.Errorf("store oauth state: %w", err)
	}
	if !ok {
		return domain.ErrInvalidState
	}
	return nil
}

// Consume accepts a state once. A replay, or an unknown state, is rejected.
func (s *RedisStateStore) Consume(ctx context.Context, state string) error {
	key, err := s.key(state)
	if err != nil {
		return err
	}
	n, err := consumeState.Run(ctx, s.client, []string{key}).Int()
	if err != nil {
		return fmt.Errorf("consume oauth state: %w", err)
	}
	if n != 1 {
		return domain.ErrInvalidState
	}
	return nil
}
