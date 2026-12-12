package domain

import "time"

const (
	// AccessRefreshLead is how early a still-valid access token is renewed.
	// Fyers rejects the token at the hard expiry, so renewal starts shortly before that.
	AccessRefreshLead = 2 * time.Minute

	accessExpiryHour   = 6
	accessExpiryMinute = 30

	// RefreshValidDays is the Fyers refresh-token lifetime.
	// It ends at 06:30 IST on the 15th day after the issue date.
	RefreshValidDays = 15
)

var ist = time.FixedZone("IST", 5*60*60+30*60)

// IST is the zone Fyers uses for token expiry.
func IST() *time.Location {
	return ist
}

// NextAccessExpiry is the next 06:30 IST boundary strictly after now.
// An access token issued at any time is valid only until that boundary.
func NextAccessExpiry(now time.Time) time.Time {
	local := now.In(ist)
	expiry := time.Date(local.Year(), local.Month(), local.Day(), accessExpiryHour, accessExpiryMinute, 0, 0, ist)
	if !local.Before(expiry) {
		expiry = expiry.AddDate(0, 0, 1)
	}
	return expiry
}

// RefreshExpiry is 06:30 IST, RefreshValidDays after the issue date.
func RefreshExpiry(issued time.Time) time.Time {
	local := issued.In(ist)
	start := time.Date(local.Year(), local.Month(), local.Day(), accessExpiryHour, accessExpiryMinute, 0, 0, ist)
	return start.AddDate(0, 0, RefreshValidDays)
}
