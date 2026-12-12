package fyers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vmysterio/algocore/internal/domain"
)

func TestLoginURL(t *testing.T) {
	client, err := NewClient("TESTAPP-100", "testsecret", "http://127.0.0.1:8080/auth/fyers/callback", nil)
	if err != nil {
		t.Fatal(err)
	}
	state := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	login, err := client.LoginURL(state)
	if err != nil {
		t.Fatal(err)
	}
	if login == "" || !contains(login, "client_id=TESTAPP-100") || !contains(login, "state="+state) {
		t.Fatalf("unexpected login url %s", login)
	}
	if contains(login, "sample_state") || contains(login, "testsecret") {
		t.Fatalf("login url leaked unexpected data: %s", login)
	}
}

func TestRefreshSendsJSONAndMapsInvalidToken(t *testing.T) {
	var got map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content type %s", r.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"s":"error","code":-501,"message":"Please provide valid refresh token"}`))
	}))
	defer server.Close()

	client, err := NewClient("TESTAPP-100", "testsecret", "http://127.0.0.1:8080/cb", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.refreshURL = server.URL

	_, err = client.RefreshAccessToken(context.Background(), "abcdefghijklmnopqrstuvwxyz", "1357")
	if !errors.Is(err, domain.ErrLoginRequired) {
		t.Fatalf("error = %v", err)
	}
	if got["grant_type"] != "refresh_token" || got["pin"] != "1357" || got["refresh_token"] != "abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("body = %#v", got)
	}
	if got["appIdHash"] == "" || got["appIdHash"] == "testsecret" {
		t.Fatalf("app hash = %q", got["appIdHash"])
	}
}

func TestRefreshRejectsPINMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"s":"error","code":-1,"message":"invalid pin"}`))
	}))
	defer server.Close()

	client, err := NewClient("TESTAPP-100", "testsecret", "http://127.0.0.1:8080/cb", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.refreshURL = server.URL

	_, err = client.RefreshAccessToken(context.Background(), "abcdefghijklmnopqrstuvwxyz", "1357")
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("error = %v", err)
	}
}

func TestExchangeAuthCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"s":"ok","code":200,"message":"","access_token":"abcdefghijklmnopqrstuvwxyz","refresh_token":"zyxwvutsrqponmlkjihgfedcba"}`))
	}))
	defer server.Close()

	client, err := NewClient("TESTAPP-100", "testsecret", "http://127.0.0.1:8080/cb", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.authURL = server.URL

	pair, err := client.ExchangeAuthCode(context.Background(), "eyJhbGciOiJIUzI1NiJ9.payload.signature")
	if err != nil {
		t.Fatal(err)
	}
	if pair.AccessToken == "" || pair.RefreshToken == "" {
		t.Fatalf("pair = %#v", pair)
	}
}

func contains(s, part string) bool {
	return len(s) >= len(part) && (s == part || len(part) == 0 || indexOf(s, part) >= 0)
}

func indexOf(s, part string) int {
	for i := 0; i+len(part) <= len(s); i++ {
		if s[i:i+len(part)] == part {
			return i
		}
	}
	return -1
}
