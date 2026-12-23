package config

import (
	"fmt"
	"net"
	"strings"

	"nativesso/internal/domain"
)

func (c Config) DefaultLDAPSettings() domain.LDAPSettings {
	return domain.LDAPSettings{
		ListenAddress: c.LDAPListenAddress, BaseDN: c.LDAPBaseDN,
		AllowAnonymous: c.LDAPAllowAnonymous, TLSCertFile: c.LDAPTLSCert,
		TLSKeyFile: c.LDAPTLSKey, TLSMode: c.LDAPTLSMode, SearchLimit: c.LDAPSearchLimit,
	}
}

func ValidateLDAPSettings(settings domain.LDAPSettings) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(settings.ListenAddress))
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("listen address must contain a host and port")
	}
	if strings.TrimSpace(settings.BaseDN) == "" || !strings.Contains(settings.BaseDN, "=") {
		return fmt.Errorf("base DN must be a distinguished name")
	}
	if (settings.TLSCertFile == "") != (settings.TLSKeyFile == "") {
		return fmt.Errorf("TLS certificate and key paths must be configured together")
	}
	mode := strings.ToLower(strings.TrimSpace(settings.TLSMode))
	if mode == "" {
		if settings.TLSCertFile == "" {
			mode = "plain"
		} else {
			mode = "ldaps"
		}
	}
	if mode != "plain" && mode != "starttls" && mode != "ldaps" {
		return fmt.Errorf("TLS mode must be plain, starttls or ldaps")
	}
	if mode != "plain" && settings.TLSCertFile == "" {
		return fmt.Errorf("StartTLS and LDAPS modes require TLS certificate and key paths")
	}
	if mode == "plain" && settings.TLSCertFile != "" {
		return fmt.Errorf("select StartTLS or LDAPS to use the configured TLS certificate")
	}
	if c := settings.Compat; c != "" && c != "standard" && c != "ad" {
		return fmt.Errorf("compatibility mode must be standard or ad")
	}
	if settings.SearchLimit < 1 || settings.SearchLimit > 10000 {
		return fmt.Errorf("search limit must be between 1 and 10000")
	}
	ip := net.ParseIP(host)
	if mode == "plain" && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("a non-loopback LDAP listener requires StartTLS or LDAPS")
	}
	return nil
}
