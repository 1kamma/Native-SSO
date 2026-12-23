package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	memory  = 64 * 1024
	time    = 3
	threads = 2
	keyLen  = 32
)

// slots bounds concurrent hashing: each run needs 64 MiB, and sign-in endpoints are reachable without authentication.
var slots = make(chan struct{}, max(2, runtime.NumCPU()))

func acquire() func() { slots <- struct{}{}; return func() { <-slots } }

func Hash(value string) (string, error) {
	if len(value) > 1024 {
		return "", fmt.Errorf("password must be at most 1024 characters")
	}
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) < 12 {
		return "", fmt.Errorf("password must be at least 12 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	release := acquire()
	digest := argon2.IDKey([]byte(value), salt, time, memory, threads, keyLen)
	release()
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", memory, time, threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(digest)), nil
}

func Verify(encoded, value string) bool {
	if len(value) > 1024 {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var m uint64
	var t uint64
	var p uint64
	for _, item := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(item, "=", 2)
		if len(pair) != 2 {
			return false
		}
		n, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false
		}
		switch pair[0] {
		case "m":
			m = n
		case "t":
			t = n
		case "p":
			p = n
		}
	}
	if m == 0 || m > 1024*1024 || t == 0 || t > 10 || p == 0 || p > 32 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 16 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != keyLen {
		return false
	}
	release := acquire()
	got := argon2.IDKey([]byte(value), salt, uint32(t), uint32(m), uint8(p), uint32(len(want)))
	release()
	return subtle.ConstantTimeCompare(got, want) == 1
}
