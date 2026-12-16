package mailer

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeSMTP accepts one message in plaintext on loopback and returns it.
func fakeSMTP(t *testing.T, requireAuth bool) (port string, got chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil { return }
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(line string) { conn.Write([]byte(line + "\r\n")) }
		say("220 fake ESMTP")
		var transcript strings.Builder
		authed := false
		for {
			line, err := r.ReadString('\n')
			if err != nil { return }
			line = strings.TrimRight(line, "\r\n")
			switch cmd := strings.ToUpper(line); {
			case strings.HasPrefix(cmd, "EHLO"):
				conn.Write([]byte("250-fake\r\n250 AUTH PLAIN\r\n"))
			case strings.HasPrefix(cmd, "AUTH PLAIN"):
				// "\x00user\x00secret" in base64
				if strings.HasSuffix(line, "AHVzZXIAc2VjcmV0") { authed = true; say("235 ok") } else { say("535 bad credentials") }
			case strings.HasPrefix(cmd, "MAIL FROM"), strings.HasPrefix(cmd, "RCPT TO"):
				if requireAuth && !authed { say("530 authentication required"); continue }
				transcript.WriteString(line + "\n")
				say("250 ok")
			case cmd == "DATA":
				say("354 go")
				for {
					l, _ := r.ReadString('\n')
					if strings.TrimRight(l, "\r\n") == "." { break }
					transcript.WriteString(l)
				}
				say("250 queued")
			case cmd == "QUIT":
				say("221 bye")
				got <- transcript.String()
				return
			default:
				say("250 ok")
			}
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), got
}

func TestSendDeliversMessageWithAuthentication(t *testing.T) {
	port, got := fakeSMTP(t, true)
	sender, err := New(Config{Host: "127.0.0.1", Port: port, Username: "user", Password: "secret", From: "NativeSSO <sso@example.com>", TLSMode: "none"})
	if err != nil { t.Fatal(err) }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err = sender.Send(ctx, Message{To: "alice@example.com", Subject: "Réinitialisation", Body: "Hello Alice\r\nLink: https://sso.example.com/x?a=1&b=2\r\n"}); err != nil { t.Fatal(err) }
	select {
	case transcript := <-got:
		for _, want := range []string{"MAIL FROM:<sso@example.com>", "RCPT TO:<alice@example.com>", "To: alice@example.com", "Subject: =?utf-8?q?R=C3=A9initialisation?=", "Hello Alice"} {
			if !strings.Contains(transcript, want) { t.Errorf("transcript missing %q:\n%s", want, transcript) }
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server never received the message")
	}
}

func TestSendReportsAuthenticationFailure(t *testing.T) {
	port, _ := fakeSMTP(t, true)
	sender, _ := New(Config{Host: "127.0.0.1", Port: port, Username: "user", Password: "wrong", From: "sso@example.com", TLSMode: "none"})
	if err := sender.Send(context.Background(), Message{To: "a@example.com", Subject: "x", Body: "y"}); err == nil { t.Fatal("bad credentials were accepted") }
}

func TestBuildRejectsHeaderInjection(t *testing.T) {
	sender, _ := New(Config{Host: "127.0.0.1", From: "sso@example.com", TLSMode: "none"})
	for _, msg := range []Message{
		{To: "a@example.com", Subject: "hi\r\nBcc: evil@example.com", Body: "x"},
		{To: "a@example.com\r\nBcc: evil@example.com", Subject: "hi", Body: "x"},
		{To: "not an address", Subject: "hi", Body: "x"},
	} {
		if _, err := sender.Build(msg, time.Now()); err == nil { t.Errorf("accepted %#v", msg) }
	}
}

func TestValidate(t *testing.T) {
	if err := Validate(Config{}); err != nil { t.Fatalf("disabled config rejected: %v", err) }
	bad := []Config{
		{Host: "smtp.example.com", From: "nonsense", TLSMode: "starttls"},
		{Host: "smtp.example.com", From: "a@example.com", TLSMode: "none"},
		{Host: "smtp.example.com", From: "a@example.com", TLSMode: "starttls", Username: "u"},
		{Host: "smtp.example.com", From: "a@example.com", TLSMode: "bogus"},
	}
	for _, cfg := range bad { if err := Validate(cfg); err == nil { t.Errorf("accepted %#v", cfg) } }
	if err := Validate(Config{Host: "127.0.0.1", From: "a@example.com", TLSMode: "none"}); err != nil { t.Errorf("loopback none rejected: %v", err) }
	if s, err := New(Config{}); s != nil || err != nil { t.Fatal("empty config must disable email") }
}
