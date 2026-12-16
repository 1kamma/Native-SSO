// Package webhook delivers signed JSON event notifications.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"time"

	"nativesso/internal/safehttp"
)

// Sign returns the X-NativeSSO-Signature value for body.
func Sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

var client = safehttp.New(10 * time.Second)

// Send POSTs body. A 2xx status is success; anything else is an error.
func Send(ctx context.Context, url, secret string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil { return err }
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NativeSSO-Webhook")
	if secret != "" { req.Header.Set("X-NativeSSO-Signature", Sign(secret, body)) }
	resp, err := client.Do(req)
	if err != nil { return err }
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 { return fmt.Errorf("receiver answered %s", resp.Status) }
	return nil
}
