// Package mailer delivers plain-text email over SMTP.
package mailer

import (
	"context"
	"crypto/tls"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"nativesso/internal/safehttp"
)

// Config describes the SMTP relay. TLSMode is "starttls" (default), "tls"
// (implicit TLS, usually port 465) or "none" (loopback relays only).
type Config struct {
	Host, Port, Username, Password, From, TLSMode string
	// TLSConfig overrides certificate verification settings, mainly for tests.
	TLSConfig *tls.Config
}

// Message is one outgoing email.
type Message struct{ To, Subject, Body string }

// Sender sends messages through one SMTP relay.
type Sender struct{ cfg Config }

// Validate checks a configuration. An empty Host means email is disabled.
func Validate(cfg Config) error {
	if cfg.Host == "" {
		return nil
	}
	if _, err := mail.ParseAddress(cfg.From); err != nil {
		return fmt.Errorf("SMTP from address is invalid: %w", err)
	}
	switch cfg.TLSMode {
	case "starttls", "tls":
	case "none":
		if ip := net.ParseIP(cfg.Host); cfg.Host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("SMTP TLS mode none is only allowed for loopback hosts")
		}
	default:
		return fmt.Errorf("SMTP TLS mode must be starttls, tls or none")
	}
	if (cfg.Username == "") != (cfg.Password == "") {
		return fmt.Errorf("SMTP username and password must be set together")
	}
	return nil
}

// New returns a Sender, or nil when email is not configured.
func New(cfg Config) (*Sender, error) {
	if cfg.Host == "" {
		return nil, nil
	}
	if cfg.Port == "" {
		cfg.Port = "587"
	}
	if cfg.TLSMode == "" {
		cfg.TLSMode = "starttls"
	}
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	return &Sender{cfg: cfg}, nil
}

func clean(value string) error {
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("header values must not contain line breaks")
	}
	return nil
}

// Build renders an RFC 5322 message. Headers are checked for injection.
func (s *Sender) Build(msg Message, now time.Time) ([]byte, error) {
	for _, value := range []string{msg.To, msg.Subject, s.cfg.From} {
		if err := clean(value); err != nil {
			return nil, err
		}
	}
	if _, err := mail.ParseAddress(msg.To); err != nil {
		return nil, fmt.Errorf("invalid recipient: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\n", s.cfg.From, msg.To, mime.QEncoding.Encode("utf-8", msg.Subject), now.Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	w := quotedprintable.NewWriter(&b)
	if _, err := w.Write([]byte(strings.ReplaceAll(msg.Body, "\r\n", "\n"))); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// Send delivers msg or returns the SMTP error.
func (s *Sender) Send(ctx context.Context, msg Message) error {
	data, err := s.Build(msg, time.Now())
	if err != nil {
		return err
	}
	from, err := mail.ParseAddress(s.cfg.From)
	if err != nil {
		return err
	}
	to, _ := mail.ParseAddress(msg.To)
	addr := net.JoinHostPort(s.cfg.Host, s.cfg.Port)
	dialer := safehttp.ConnectorDialer(15 * time.Second)
	tlsConfig := s.cfg.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	}
	tlsConfig = tlsConfig.Clone()
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = s.cfg.Host
	}
	var conn net.Conn
	if s.cfg.TLSMode == "tls" {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	client, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer client.Close()
	if s.cfg.TLSMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("SMTP server does not offer STARTTLS")
		}
		if err = client.StartTLS(tlsConfig); err != nil {
			return err
		}
	}
	if s.cfg.Username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return fmt.Errorf("SMTP server does not offer authentication")
		}
		if err = client.Auth(smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)); err != nil {
			return err
		}
	}
	if err = client.Mail(from.Address); err != nil {
		return err
	}
	if err = client.Rcpt(to.Address); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err = w.Write(data); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return client.Quit()
}
