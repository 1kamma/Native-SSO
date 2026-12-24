package webhook

import (
	"context"
	"strings"
	"testing"
)

// C-7: a failed delivery must not put the URL (a credential for chat webhooks) into the error text.
func TestSendErrorsDoNotContainTheURL(t *testing.T) {
	err := Send(context.Background(), "https://hooks.example.invalid/services/T000/B000/SECRETVALUE", "", []byte("{}"))
	if err == nil {
		t.Skip("the test host resolved")
	}
	if strings.Contains(err.Error(), "SECRETVALUE") || strings.Contains(err.Error(), "/services/") {
		t.Errorf("the error contains the URL path: %v", err)
	}
}
