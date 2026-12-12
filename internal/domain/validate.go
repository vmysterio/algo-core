package domain

import (
	"fmt"
	"net/url"
	"unicode"
)

const (
	minTokenLength = 20
	maxTokenLength = 8192
	minAuthCodeLen = 16
	maxAuthCodeLen = 8192
)

// ValidateAppID checks the Fyers app id shape without treating it as a secret.
func ValidateAppID(id string) error {
	if len(id) < 4 || len(id) > 64 {
		return fmt.Errorf("%w: app id length", ErrInvalidInput)
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return fmt.Errorf("%w: app id characters", ErrInvalidInput)
	}
	return nil
}

// ValidateSecret checks the app secret is present and printable.
// The value itself must never be logged.
func ValidateSecret(secret string) error {
	if len(secret) < 4 || len(secret) > 256 {
		return fmt.Errorf("%w: app secret length", ErrInvalidInput)
	}
	for _, r := range secret {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("%w: app secret characters", ErrInvalidInput)
		}
	}
	return nil
}

// ValidatePIN checks the 4 digit Fyers PIN used only for refresh calls.
func ValidatePIN(pin string) error {
	if len(pin) != 4 {
		return fmt.Errorf("%w: pin must be 4 digits", ErrInvalidInput)
	}
	for _, r := range pin {
		if r < '0' || r > '9' {
			return fmt.Errorf("%w: pin must be 4 digits", ErrInvalidInput)
		}
	}
	return nil
}

// ValidateRedirectURL allows https, and http only for a loopback host.
func ValidateRedirectURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
		return fmt.Errorf("%w: redirect url", ErrInvalidInput)
	}
	if u.User != nil {
		return fmt.Errorf("%w: redirect url must not include credentials", ErrInvalidInput)
	}
	if u.Fragment != "" {
		return fmt.Errorf("%w: redirect url must not include a fragment", ErrInvalidInput)
	}
	host := u.Hostname()
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	switch u.Scheme {
	case "https":
	case "http":
		if !loopback {
			return fmt.Errorf("%w: redirect url must use https", ErrInvalidInput)
		}
	default:
		return fmt.Errorf("%w: redirect url scheme", ErrInvalidInput)
	}
	return nil
}

// ValidateState checks the unguessable OAuth state this service generates.
func ValidateState(state string) error {
	if len(state) != 64 {
		return fmt.Errorf("%w: oauth state", ErrInvalidInput)
	}
	for _, r := range state {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			continue
		}
		return fmt.Errorf("%w: oauth state", ErrInvalidInput)
	}
	return nil
}

// ValidateAuthCode checks the authorization code from the Fyers redirect.
func ValidateAuthCode(code string) error {
	if len(code) < minAuthCodeLen || len(code) > maxAuthCodeLen {
		return fmt.Errorf("%w: auth code", ErrInvalidInput)
	}
	for _, r := range code {
		if r > unicode.MaxASCII || r <= ' ' || r == '"' || r == '\\' || r == '<' || r == '>' || r == '&' {
			return fmt.Errorf("%w: auth code", ErrInvalidInput)
		}
	}
	return nil
}

// ValidateToken checks an access or refresh token before it is stored or sent.
func ValidateToken(token string) error {
	if len(token) < minTokenLength || len(token) > maxTokenLength {
		return fmt.Errorf("%w: token length", ErrInvalidInput)
	}
	for i := 0; i < len(token); i++ {
		if token[i] <= ' ' || token[i] > 0x7e {
			return fmt.Errorf("%w: token characters", ErrInvalidInput)
		}
	}
	return nil
}

// ValidateRedisAddr checks a host:port style Redis address.
func ValidateRedisAddr(addr string) error {
	if addr == "" || len(addr) > 256 {
		return fmt.Errorf("%w: redis address", ErrInvalidInput)
	}
	for _, r := range addr {
		if r <= ' ' || r > 0x7e {
			return fmt.Errorf("%w: redis address", ErrInvalidInput)
		}
	}
	u, err := url.Parse("//" + addr)
	if err != nil || u.Hostname() == "" || u.Port() == "" {
		return fmt.Errorf("%w: redis address", ErrInvalidInput)
	}
	return nil
}

// ValidateKeyPrefix limits Redis key prefixes to a safe character set.
func ValidateKeyPrefix(prefix string) error {
	if len(prefix) < 1 || len(prefix) > 64 {
		return fmt.Errorf("%w: redis key prefix", ErrInvalidInput)
	}
	for _, r := range prefix {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == ':' || r == '_' || r == '-':
		default:
			return fmt.Errorf("%w: redis key prefix", ErrInvalidInput)
		}
	}
	return nil
}
