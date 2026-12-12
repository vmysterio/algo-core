package domain

import "testing"

func TestValidators(t *testing.T) {
	if err := ValidateAppID("TESTAPP-100"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAppID("bad id"); err == nil {
		t.Fatal("expected app id rejection")
	}
	if err := ValidatePIN("1357"); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePIN("13579"); err == nil {
		t.Fatal("expected pin rejection")
	}
	if err := ValidatePIN("13a7"); err == nil {
		t.Fatal("expected pin rejection")
	}
	if err := ValidateRedirectURL("http://127.0.0.1:8080/auth/fyers/callback"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRedirectURL("http://example.com/callback"); err == nil {
		t.Fatal("expected remote http rejection")
	}
	if err := ValidateRedirectURL("https://user:pass@example.com/callback"); err == nil {
		t.Fatal("expected credential rejection")
	}
	if err := ValidateState("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateState("not-hex"); err == nil {
		t.Fatal("expected state rejection")
	}
	if err := ValidateAuthCode("eyJhbGciOiJIUzI1NiJ9.payload.sig"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAuthCode("bad code"); err == nil {
		t.Fatal("expected auth code rejection")
	}
	if err := ValidateToken("abcdefghijklmnopqrstuvwxyz"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRedisAddr("127.0.0.1:6379"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRedisAddr("redis"); err == nil {
		t.Fatal("expected redis address rejection")
	}
}
