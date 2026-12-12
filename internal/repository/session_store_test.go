package repository

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/vmysterio/algocore/internal/domain"
)

func newTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	server := miniredis.RunT(t)
	return redis.NewClient(&redis.Options{Addr: server.Addr()})
}

func TestSessionRoundTrip(t *testing.T) {
	ctx := context.Background()
	store, err := NewRedisSessionStore(newTestRedis(t), "algoCore:fyers")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	session := domain.Session{
		AccessToken:      "abcdefghijklmnopqrstuvwxyz",
		AccessExpiresAt:  now.Add(2 * time.Hour),
		RefreshToken:     "zyxwvutsrqponmlkjihgfedcba",
		RefreshExpiresAt: now.Add(10 * 24 * time.Hour),
		UpdatedAt:        now,
	}
	if err := store.Save(ctx, session); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AccessToken != session.AccessToken || loaded.RefreshToken != session.RefreshToken {
		t.Fatalf("loaded = %#v", loaded)
	}
	if !loaded.AccessExpiresAt.Equal(session.AccessExpiresAt) {
		t.Fatalf("access expiry = %s", loaded.AccessExpiresAt)
	}
}

func TestLegacyRefreshKeyIsNotTheAccessToken(t *testing.T) {
	ctx := context.Background()
	client := newTestRedis(t)
	prefix := "algoCore:fyers"
	if err := client.Set(ctx, prefix+":access_token", "abcdefghijklmnopqrstuvwxyz", time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	if err := client.Set(ctx, prefix+":refresh_token", "zyxwvutsrqponmlkjihgfedcba", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := client.Set(ctx, prefix+":expires_at", time.Now().Add(time.Hour).Format(time.RFC3339), time.Hour).Err(); err != nil {
		t.Fatal(err)
	}

	store, err := NewRedisSessionStore(client, prefix)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.RefreshToken != "zyxwvutsrqponmlkjihgfedcba" {
		t.Fatalf("refresh token = %s", loaded.RefreshToken)
	}
	if loaded.AccessToken != "abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("access token = %s", loaded.AccessToken)
	}
}

func TestStateIsSingleUse(t *testing.T) {
	ctx := context.Background()
	store, err := NewRedisStateStore(newTestRedis(t), "algoCore:fyers")
	if err != nil {
		t.Fatal(err)
	}
	state := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := store.Put(ctx, state, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.Consume(ctx, state); err != nil {
		t.Fatal(err)
	}
	if err := store.Consume(ctx, state); err == nil {
		t.Fatal("expected replay rejection")
	}
}
