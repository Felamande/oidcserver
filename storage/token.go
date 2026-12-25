package storage

import "time"

// Token is an in-memory opaque bearer access token record.
type Token struct {
	ID            string
	ApplicationID string
	Subject       string
	Audience      []string
	Expiration    time.Time
	Scopes        []string
}
