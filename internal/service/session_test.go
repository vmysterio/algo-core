package service

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/vmysterio/algocore/internal/domain"
)

type memSessions struct {
	session domain.Session
	saved   int
	deleted int
}

func (m *memSessions) Load(context.Context) (domain.Session, error) {
	if m.session.AccessToken == "" && m.session.RefreshToken == "" {
		return domain.Session{}, domain.ErrNotFound
	}
	return m.session, nil
}

func (m *memSessions) Save(_ context.Context, session domain.Session) error {
	m.session = session
	m.saved++
	return nil
}

func (m *memSessions) Delete(context.Context) error {
	m.session = domain.Session{}
	m.deleted++
	return nil
}

type memStates struct {
	states map[string]time.Time
}

func (m *memStates) Put(_ context.Context, state string, ttl time.Duration) error {
	if m.states == nil {
		m.states = map[string]time.Time{}
	}
	m.states[state] = time.Now().Add(ttl)
	return nil
}

func (m *memStates) Consume(_ context.Context, state string) error {
	if _, ok := m.states[state]; !ok {
		return domain.ErrInvalidState
	}
	delete(m.states, state)
	return nil
}

type fakeBroker struct {
	refreshCalls int
	refreshErr   error
	refreshPair  domain.TokenPair
	exchangePair domain.TokenPair
}

func (f *fakeBroker) LoginURL(state string) (string, error) {
	return "https://api-t1.fyers.in/api/v3/generate-authcode?state=" + state, nil
}

func (f *fakeBroker) ExchangeAuthCode(context.Context, string) (domain.TokenPair, error) {
	return f.exchangePair, nil
}

func (f *fakeBroker) RefreshAccessToken(context.Context, string, string) (domain.TokenPair, error) {
	f.refreshCalls++
	if f.refreshErr != nil {
		return domain.TokenPair{}, f.refreshErr
	}
	return f.refreshPair, nil
}

func testService(t *testing.T, sessions *memSessions, broker *fakeBroker) *SessionService {
	t.Helper()
	svc, err := NewSessionService(broker, sessions, &memStates{}, "1357", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestEnsureReusesValidAccessToken(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, domain.IST())
	sessions := &memSessions{session: domain.Session{
		AccessToken:      "abcdefghijklmnopqrstuvwxyz",
		AccessExpiresAt:  now.Add(4 * time.Hour),
		RefreshToken:     "zyxwvutsrqponmlkjihgfedcba",
		RefreshExpiresAt: now.Add(48 * time.Hour),
	}}
	broker := &fakeBroker{}
	svc := testService(t, sessions, broker)
	svc.now = func() time.Time { return now }

	got, err := svc.EnsureAccessToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != sessions.session.AccessToken || got.Refreshed {
		t.Fatalf("result = %#v", got)
	}
	if broker.refreshCalls != 0 {
		t.Fatalf("refresh calls = %d", broker.refreshCalls)
	}
}

func TestEnsureRefreshesWhenAccessExpired(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, domain.IST())
	sessions := &memSessions{session: domain.Session{
		AccessToken:      "abcdefghijklmnopqrstuvwxyz",
		AccessExpiresAt:  now.Add(-time.Minute),
		RefreshToken:     "zyxwvutsrqponmlkjihgfedcba",
		RefreshExpiresAt: now.Add(48 * time.Hour),
	}}
	broker := &fakeBroker{refreshPair: domain.TokenPair{
		AccessToken: "newaccesstokenvalue123456",
	}}
	svc := testService(t, sessions, broker)
	svc.now = func() time.Time { return now }

	got, err := svc.EnsureAccessToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Refreshed || got.AccessToken != "newaccesstokenvalue123456" {
		t.Fatalf("result = %#v", got)
	}
	if sessions.session.RefreshToken != "zyxwvutsrqponmlkjihgfedcba" {
		t.Fatal("refresh token should be kept when Fyers does not rotate it")
	}
	if !sessions.session.RefreshExpiresAt.Equal(now.Add(48 * time.Hour)) {
		t.Fatal("refresh expiry should stay unchanged")
	}
	if !sessions.session.AccessExpiresAt.Equal(domain.NextAccessExpiry(now)) {
		t.Fatalf("access expiry = %s", sessions.session.AccessExpiresAt)
	}
}

func TestEnsureRotatesRefreshToken(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, domain.IST())
	sessions := &memSessions{session: domain.Session{
		AccessToken:      "abcdefghijklmnopqrstuvwxyz",
		AccessExpiresAt:  now.Add(-time.Minute),
		RefreshToken:     "zyxwvutsrqponmlkjihgfedcba",
		RefreshExpiresAt: now.Add(time.Hour),
	}}
	broker := &fakeBroker{refreshPair: domain.TokenPair{
		AccessToken:  "newaccesstokenvalue123456",
		RefreshToken: "rotatedrefreshtokenvalue1",
	}}
	svc := testService(t, sessions, broker)
	svc.now = func() time.Time { return now }

	if _, err := svc.EnsureAccessToken(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sessions.session.RefreshToken != "rotatedrefreshtokenvalue1" {
		t.Fatalf("refresh = %s", sessions.session.RefreshToken)
	}
	if !sessions.session.RefreshExpiresAt.Equal(domain.RefreshExpiry(now)) {
		t.Fatalf("refresh expiry = %s", sessions.session.RefreshExpiresAt)
	}
}

func TestEnsureLoginRequiredWhenRefreshExpired(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, domain.IST())
	sessions := &memSessions{session: domain.Session{
		AccessToken:      "abcdefghijklmnopqrstuvwxyz",
		AccessExpiresAt:  now.Add(-time.Minute),
		RefreshToken:     "zyxwvutsrqponmlkjihgfedcba",
		RefreshExpiresAt: now.Add(-time.Minute),
	}}
	broker := &fakeBroker{}
	svc := testService(t, sessions, broker)
	svc.now = func() time.Time { return now }

	_, err := svc.EnsureAccessToken(context.Background())
	if !errors.Is(err, domain.ErrLoginRequired) {
		t.Fatalf("error = %v", err)
	}
	if broker.refreshCalls != 0 {
		t.Fatal("expired refresh token must not be sent")
	}
	if sessions.deleted != 1 {
		t.Fatalf("deleted = %d", sessions.deleted)
	}
}

func TestEnsureKeepsAccessWhenRefreshCallFails(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, domain.IST())
	sessions := &memSessions{session: domain.Session{
		AccessToken:      "abcdefghijklmnopqrstuvwxyz",
		AccessExpiresAt:  now.Add(time.Minute),
		RefreshToken:     "zyxwvutsrqponmlkjihgfedcba",
		RefreshExpiresAt: now.Add(48 * time.Hour),
	}}
	broker := &fakeBroker{refreshErr: domain.ErrUpstream}
	svc := testService(t, sessions, broker)
	svc.now = func() time.Time { return now }

	got, err := svc.EnsureAccessToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != "abcdefghijklmnopqrstuvwxyz" || got.Refreshed {
		t.Fatalf("result = %#v", got)
	}
	if _, err := svc.EnsureAccessToken(context.Background()); err != nil {
		t.Fatal(err)
	}
	if broker.refreshCalls != 1 {
		t.Fatalf("refresh calls = %d", broker.refreshCalls)
	}
}

func TestCompleteLoginStoresBothTokens(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, domain.IST())
	sessions := &memSessions{}
	states := &memStates{}
	broker := &fakeBroker{exchangePair: domain.TokenPair{
		AccessToken:  "abcdefghijklmnopqrstuvwxyz",
		RefreshToken: "zyxwvutsrqponmlkjihgfedcba",
	}}
	svc, err := NewSessionService(broker, sessions, states, "1357", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return now }

	loginURL, err := svc.StartLogin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	state := loginURL[len(loginURL)-64:]
	if err := svc.CompleteLogin(context.Background(), "eyJhbGciOiJIUzI1NiJ9.payload.signature", state); err != nil {
		t.Fatal(err)
	}
	if sessions.session.AccessToken == "" || sessions.session.RefreshToken == "" {
		t.Fatalf("session = %#v", sessions.session)
	}
	if err := svc.CompleteLogin(context.Background(), "eyJhbGciOiJIUzI1NiJ9.payload.signature", state); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("replay error = %v", err)
	}
}

func TestCompleteLoginRejectsBadInputBeforeConsume(t *testing.T) {
	states := &memStates{states: map[string]time.Time{
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": time.Now().Add(time.Minute),
	}}
	svc, err := NewSessionService(&fakeBroker{}, &memSessions{}, states, "1357", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	err = svc.CompleteLogin(context.Background(), "bad code", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("error = %v", err)
	}
	if len(states.states) != 1 {
		t.Fatal("invalid auth code consumed the state")
	}
}
