package store

import (
	"context"
	"testing"
	"time"
)

// AU-11: an invalid reset token is rejected before the password is hashed.
func TestInvalidResetTokenSkipsHashing(t *testing.T) {
	database := openTestStore(t, "au11-reset.db")
	start := time.Now()
	if err := database.ResetPasswordWithToken(context.Background(), "no-such-token", "a brand new password", ""); err == nil {
		t.Fatal("an unknown token was accepted")
	}
	if took := time.Since(start); took > 150*time.Millisecond {
		t.Fatalf("an invalid token cost %v, so the password was hashed first", took)
	}
}
