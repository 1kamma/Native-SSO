package config

import (
	"fmt"
	"net"
	"strings"

	"nativesso/internal/domain"
)

func (c Config) DefaultRADIUSSettings() domain.RADIUSSettings {
	return domain.RADIUSSettings{ListenAddress: c.RADIUSListenAddress}
}

func ValidateRADIUSSettings(settings domain.RADIUSSettings) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(settings.ListenAddress))
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("listen address must contain a host and port")
	}
	return nil
}
