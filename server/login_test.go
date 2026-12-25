package server

import (
	"testing"
	"time"
)

func TestLoginCookieSigning(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	now := time.Unix(1_700_000_000, 0)
	payload := loginCookiePayload{
		AuthRequestID: "req-1",
		CSRF:          "csrf-1",
		ExpiresAt:     now.Add(10 * time.Minute).Unix(),
	}
	value, err := signLoginCookie(payload, key)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := verifyLoginCookie(value, key, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if decoded.AuthRequestID != payload.AuthRequestID || decoded.CSRF != payload.CSRF {
		t.Fatalf("decoded mismatch: %+v", decoded)
	}

	// Tampered payload or signature must fail.
	if _, err := verifyLoginCookie(value[:len(value)-1]+"x", key, now); err == nil {
		t.Fatal("tampered signature accepted")
	}
	if _, err := verifyLoginCookie(value, append([]byte(nil), key...), now.Add(11*time.Minute)); err == nil {
		t.Fatal("expired cookie accepted")
	}
	otherKey := make([]byte, 32)
	otherKey[0] = 99
	if _, err := verifyLoginCookie(value, otherKey, now); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestRateLimiterBackoff(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := newRateLimiter(5, time.Minute, time.Minute, 15*time.Minute, func() time.Time { return now })
	if allowed, _ := limiter.Allow("1.2.3.4"); !allowed {
		t.Fatal("fresh key blocked")
	}
	for i := 0; i < 5; i++ {
		limiter.RecordFailure("1.2.3.4")
	}
	if allowed, retry := limiter.Allow("1.2.3.4"); allowed || retry <= 0 {
		t.Fatalf("expected block after 5 failures, allowed=%v retry=%v", allowed, retry)
	}
	if allowed, _ := limiter.Allow("5.6.7.8"); !allowed {
		t.Fatal("other key blocked")
	}
	// After first lockout expires, another 5 failures cause a longer lockout.
	now = now.Add(time.Minute + time.Second)
	if allowed, _ := limiter.Allow("1.2.3.4"); !allowed {
		t.Fatal("still blocked after first lockout")
	}
	for i := 0; i < 5; i++ {
		limiter.RecordFailure("1.2.3.4")
	}
	now = now.Add(2*time.Minute - time.Second)
	if allowed, _ := limiter.Allow("1.2.3.4"); allowed {
		t.Fatal("second lockout should last 2 minutes")
	}
	now = now.Add(2 * time.Second)
	if allowed, _ := limiter.Allow("1.2.3.4"); !allowed {
		t.Fatal("second lockout did not expire")
	}
	limiter.Reset("1.2.3.4")
	if allowed, _ := limiter.Allow("1.2.3.4"); !allowed {
		t.Fatal("reset did not clear block")
	}
}
