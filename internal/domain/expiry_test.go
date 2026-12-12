package domain

import (
	"testing"
	"time"
)

func TestNextAccessExpiry(t *testing.T) {
	loc := IST()
	tests := []struct {
		name string
		now  time.Time
		want time.Time
	}{
		{
			name: "midday expires next morning",
			now:  time.Date(2026, 12, 4, 12, 0, 0, 0, loc),
			want: time.Date(2026, 12, 5, 6, 30, 0, 0, loc),
		},
		{
			name: "just before cutoff expires the same morning",
			now:  time.Date(2026, 12, 4, 6, 29, 0, 0, loc),
			want: time.Date(2026, 12, 4, 6, 30, 0, 0, loc),
		},
		{
			name: "exactly at cutoff rolls to the next day",
			now:  time.Date(2026, 12, 4, 6, 30, 0, 0, loc),
			want: time.Date(2026, 12, 5, 6, 30, 0, 0, loc),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NextAccessExpiry(tt.now)
			if !got.Equal(tt.want) {
				t.Fatalf("expiry = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestRefreshExpiry(t *testing.T) {
	loc := IST()
	issued := time.Date(2026, 12, 4, 12, 0, 0, 0, loc)
	want := time.Date(2026, 12, 19, 6, 30, 0, 0, loc)
	got := RefreshExpiry(issued)
	if !got.Equal(want) {
		t.Fatalf("expiry = %s, want %s", got, want)
	}
}

func TestSessionUsable(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, IST())
	token := "abcdefghijklmnopqrstuvwxyz"
	session := Session{
		AccessToken:      token,
		AccessExpiresAt:  now.Add(3 * time.Hour),
		RefreshToken:     token,
		RefreshExpiresAt: now.Add(10 * 24 * time.Hour),
	}

	if session.AccessNeedsRefresh(now, AccessRefreshLead) {
		t.Fatal("access token should still be reused")
	}
	if !session.AccessNeedsRefresh(now.Add(3*time.Hour-time.Minute), AccessRefreshLead) {
		t.Fatal("access token inside the lead window should be refreshed")
	}
	if !session.RefreshUsable(now) {
		t.Fatal("refresh token should be usable")
	}
	if session.RefreshUsable(session.RefreshExpiresAt) {
		t.Fatal("refresh token should be expired at its expiry instant")
	}
}
