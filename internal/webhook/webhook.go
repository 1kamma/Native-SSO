// Package webhook delivers signed JSON event notifications.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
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
	if err != nil {
		return redact(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NativeSSO-Webhook")
	if secret != "" {
		req.Header.Set("X-NativeSSO-Signature", Sign(secret, body))
	}
	resp, err := client.Do(req)
	if err != nil {
		return redact(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("receiver answered %s", resp.Status)
	}
	return nil
}

// redact removes the URL from a transport error. Chat webhook URLs are credentials, and the error text ends up in
// logs and in the delivery record.
func redact(err error) error {
	var urlErr *neturl.Error
	if errors.As(err, &urlErr) {
		host := ""
		if u, perr := neturl.Parse(urlErr.URL); perr == nil {
			host = u.Scheme + "://" + u.Host
		}
		return fmt.Errorf("webhook delivery to %s failed: %v", host, urlErr.Err)
	}
	return err
}
