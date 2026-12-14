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
	"net"
	"net/http"
	"syscall"
	"time"
)

// Sign returns the X-NativeSSO-Signature value for body.
func Sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// client never follows redirects and refuses to connect to link-local
// addresses (cloud metadata endpoints) even if a hostname resolves to one.
var client = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil { return err }
			if ip := net.ParseIP(host); ip != nil && (ip.IsLinkLocalUnicast() || ip.IsUnspecified()) { return fmt.Errorf("refusing to connect to %s", ip) }
			return nil
		}}).DialContext,
	},
}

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
