package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const stepSeconds int64 = 30

func GenerateSecret() ([]byte, string, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return nil, "", err
	}
	return secret, base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret), nil
}

func ProvisioningURI(issuer, account, encodedSecret string) string {
	label := url.PathEscape(strings.TrimSpace(issuer) + ":" + strings.TrimSpace(account))
	values := url.Values{"secret": {encodedSecret}, "issuer": {strings.TrimSpace(issuer)}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + label + "?" + values.Encode()
}

func Code(secret []byte, at time.Time) string { return codeForCounter(secret, at.Unix()/stepSeconds) }

func Verify(secret []byte, value string, at time.Time) (int64, bool) {
	value = strings.TrimSpace(value)
	if len(value) != 6 {
		return 0, false
	}
	if _, err := strconv.Atoi(value); err != nil {
		return 0, false
	}
	counter := at.Unix() / stepSeconds
	for offset := int64(-1); offset <= 1; offset++ {
		candidate := counter + offset
		if hmac.Equal([]byte(codeForCounter(secret, candidate)), []byte(value)) {
			return candidate, true
		}
	}
	return 0, false
}

func codeForCounter(secret []byte, counter int64) string {
	message := make([]byte, 8)
	binary.BigEndian.PutUint64(message, uint64(counter))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(message)
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	value := (uint32(digest[offset])&0x7f)<<24 | uint32(digest[offset+1])<<16 | uint32(digest[offset+2])<<8 | uint32(digest[offset+3])
	return fmt.Sprintf("%06d", value%1000000)
}

func NormalizeRecoveryCode(value string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(value)))
}
