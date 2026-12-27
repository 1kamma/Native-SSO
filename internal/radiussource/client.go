package radiussource

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"nativesso/internal/debugtrace"
	"nativesso/internal/domain"
	"nativesso/internal/safehttp"
)

func Validate(source domain.RADIUSSource) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(source.Server))
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("RADIUS server must contain a host and port")
	}
	if len(source.Secret) < 16 {
		return fmt.Errorf("RADIUS shared secret must contain at least 16 characters")
	}
	if source.TimeoutSecs < 1 || source.TimeoutSecs > 30 {
		return fmt.Errorf("RADIUS timeout must be between 1 and 30 seconds")
	}
	return nil
}

// Result codes of an exchange.
const (
	Accept    = 2
	Reject    = 3
	Challenge = 11
)

// Outcome is the answer to one Access-Request. For Challenge, Message is the
// text to show the user and State must be echoed in the follow-up request.
type Outcome struct {
	Code    int
	Message string
	State   []byte
}

// ChallengeError is returned by Authenticate when the server wants a further
// answer. Callers that cannot ask the user (LDAP binds, API logins) treat it as a failure.
type ChallengeError struct{ Outcome }

func (e *ChallengeError) Error() string {
	return "RADIUS Access-Challenge requires an interactive answer"
}

// Exchange sends one Access-Request. For the follow-up to a challenge, pass the
// challenge's State and the user's answer as password.
func Exchange(source domain.RADIUSSource, username, password string, state []byte) (Outcome, error) {
	if err := Validate(source); err != nil {
		return Outcome{}, err
	}
	if strings.TrimSpace(username) == "" || password == "" {
		return Outcome{}, fmt.Errorf("username and password are required")
	}
	tracing := debugtrace.Active(debugtrace.CategorySource, source.ID)
	started := time.Now()
	var trace strings.Builder
	finish := func(outcome string) {
		if tracing {
			debugtrace.Source(source.ID, "RADIUS Access-Request for "+username, outcome, trace.String())
		}
	}
	if tracing {
		kind := "first request"
		if len(state) > 0 {
			kind = fmt.Sprintf("answer to an Access-Challenge (State, %d bytes)", len(state))
		}
		fmt.Fprintf(&trace, "Request to %s (UDP), timeout %ds, %s\n  User-Name: %s\n  User-Password: %s (encrypted with the shared secret, which is %s)\n", source.Server, source.TimeoutSecs, kind, username, debugtrace.Redacted, debugtrace.Redacted)
	}
	connection, err := safehttp.ConnectorDialer(time.Duration(source.TimeoutSecs)*time.Second).Dial("udp", source.Server)
	if err != nil {
		if tracing {
			fmt.Fprintf(&trace, "Error after %s\n  %v\n", time.Since(started).Round(time.Millisecond), err)
		}
		finish("error: " + err.Error())
		return Outcome{}, fmt.Errorf("connect to RADIUS server: %w", err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(time.Duration(source.TimeoutSecs) * time.Second))
	packet, identifier, authenticator, err := accessRequest(username, password, []byte(source.Secret), state)
	if err != nil {
		finish("error: " + err.Error())
		return Outcome{}, err
	}
	if tracing {
		fmt.Fprintf(&trace, "  packet: identifier %d, %d bytes, sent from %s\n", identifier, len(packet), connection.LocalAddr())
	}
	if _, err = connection.Write(packet); err != nil {
		if tracing {
			fmt.Fprintf(&trace, "Error sending\n  %v\n", err)
		}
		finish("error: " + err.Error())
		return Outcome{}, fmt.Errorf("send RADIUS Access-Request: %w", err)
	}
	buffer := make([]byte, 4096)
	length, err := connection.Read(buffer)
	if err != nil {
		if tracing {
			fmt.Fprintf(&trace, "No answer after %s\n  %v\n  (UDP gives no answer for a wrong address, a firewall, or a server that does not know this client; a refusal message means nothing listens on the port)\n", time.Since(started).Round(time.Millisecond), err)
		}
		finish("error: " + err.Error())
		return Outcome{}, fmt.Errorf("receive RADIUS response: %w", err)
	}
	response := buffer[:length]
	if tracing {
		fmt.Fprintf(&trace, "Response after %s\n  %d bytes from %s, code %d (%s)\n", time.Since(started).Round(time.Millisecond), length, connection.RemoteAddr(), response[0], codeName(int(response[0])))
	}
	if err = validateResponse(response, identifier, authenticator, []byte(source.Secret)); err != nil {
		if tracing {
			fmt.Fprintf(&trace, "  the response did not validate: %v\n  (a wrong shared secret is the usual cause: the Response Authenticator is computed with it)\n", err)
		}
		finish("error: " + err.Error())
		return Outcome{}, err
	}
	if tracing {
		trace.WriteString("  the Response Authenticator is valid, so the shared secret is right\n")
	}
	out := Outcome{Code: int(response[0])}
	for offset := 20; offset+2 <= len(response); {
		l := int(response[offset+1])
		if l < 2 || offset+l > len(response) {
			finish("error: invalid attribute in RADIUS response")
			return Outcome{}, fmt.Errorf("invalid attribute in RADIUS response")
		}
		if tracing {
			fmt.Fprintf(&trace, "  attribute %d (%s): %s\n", response[offset], attributeName(response[offset]), attributeValue(response[offset], response[offset+2:offset+l]))
		}
		switch response[offset] {
		case 18:
			if out.Message == "" {
				out.Message = sanitizeMessage(response[offset+2 : offset+l])
			}
		case 24:
			out.State = append([]byte(nil), response[offset+2:offset+l]...)
		}
		offset += l
	}
	switch out.Code {
	case Accept, Reject:
		finish(codeName(out.Code))
		return out, nil
	case Challenge:
		if len(out.State) == 0 {
			finish("error: Access-Challenge without a State attribute")
			return Outcome{}, fmt.Errorf("RADIUS Access-Challenge without a State attribute")
		}
		finish(codeName(out.Code))
		return out, nil
	}
	finish(fmt.Sprintf("error: unexpected response code %d", response[0]))
	return Outcome{}, fmt.Errorf("unexpected RADIUS response code %d", response[0])
}

func codeName(code int) string {
	switch code {
	case Accept:
		return "Access-Accept"
	case Reject:
		return "Access-Reject"
	case Challenge:
		return "Access-Challenge"
	}
	return "unknown"
}

var attributeNames = map[byte]string{1: "User-Name", 18: "Reply-Message", 24: "State", 25: "Class", 26: "Vendor-Specific", 27: "Session-Timeout", 28: "Idle-Timeout", 79: "EAP-Message", 80: "Message-Authenticator"}

func attributeName(code byte) string {
	if name, ok := attributeNames[code]; ok {
		return name
	}
	return "other"
}

// attributeValue shows an attribute of a response: text when it is printable, otherwise its start in hex.
func attributeValue(code byte, value []byte) string {
	if code == 2 {
		return debugtrace.Redacted
	}
	printable := len(value) > 0
	for _, b := range value {
		if b < 32 || b > 126 {
			printable = false
			break
		}
	}
	if printable {
		return string(value)
	}
	head := value
	if len(head) > 32 {
		head = head[:32]
	}
	return fmt.Sprintf("%d bytes, hex %x", len(value), head)
}

// sanitizeMessage keeps printable text from a server-supplied Reply-Message.
func sanitizeMessage(b []byte) string {
	out := make([]rune, 0, len(b))
	for _, r := range string(b) {
		if r >= 32 && r != 127 {
			out = append(out, r)
		}
	}
	if len(out) > 200 {
		out = out[:200]
	}
	return strings.TrimSpace(string(out))
}

// Authenticate is the non-interactive check: nil only for Access-Accept.
func Authenticate(source domain.RADIUSSource, username, password string) error {
	out, err := Exchange(source, username, password, nil)
	if err != nil {
		return err
	}
	switch out.Code {
	case Accept:
		return nil
	case Challenge:
		return &ChallengeError{out}
	}
	return fmt.Errorf("RADIUS Access-Reject")
}

func accessRequest(username, password string, secret []byte, state []byte) ([]byte, byte, [16]byte, error) {
	if len(username) > 253 {
		return nil, 0, [16]byte{}, fmt.Errorf("RADIUS username exceeds 253 bytes")
	}
	if len(password) > 128 {
		return nil, 0, [16]byte{}, fmt.Errorf("RADIUS PAP password exceeds 128 bytes")
	}
	var authenticator [16]byte
	if _, err := rand.Read(authenticator[:]); err != nil {
		return nil, 0, authenticator, err
	}
	var id [1]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, 0, authenticator, err
	}
	encrypted := encryptPassword([]byte(password), secret, authenticator[:])
	attributes := append([]byte{1, byte(len(username) + 2)}, []byte(username)...)
	attributes = append(attributes, 2, byte(len(encrypted)+2))
	attributes = append(attributes, encrypted...)
	if len(state) > 0 {
		if len(state) > 253 {
			return nil, 0, authenticator, fmt.Errorf("RADIUS State exceeds 253 bytes")
		}
		attributes = append(attributes, 24, byte(len(state)+2))
		attributes = append(attributes, state...)
	}
	messageOffset := 20 + len(attributes) + 2
	attributes = append(attributes, 80, 18)
	attributes = append(attributes, make([]byte, 16)...)
	packet := make([]byte, 20+len(attributes))
	packet[0], packet[1] = 1, id[0]
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[4:20], authenticator[:])
	copy(packet[20:], attributes)
	mac := hmac.New(md5.New, secret)
	_, _ = mac.Write(packet)
	copy(packet[messageOffset:messageOffset+16], mac.Sum(nil))
	return packet, id[0], authenticator, nil
}

func encryptPassword(password, secret, authenticator []byte) []byte {
	length := ((len(password) + 15) / 16) * 16
	if length == 0 {
		length = 16
	}
	plain, encrypted := make([]byte, length), make([]byte, length)
	copy(plain, password)
	previous := authenticator
	for offset := 0; offset < length; offset += 16 {
		digest := md5.Sum(append(append([]byte(nil), secret...), previous...))
		for index := 0; index < 16; index++ {
			encrypted[offset+index] = plain[offset+index] ^ digest[index]
		}
		previous = encrypted[offset : offset+16]
	}
	return encrypted
}

func validateResponse(packet []byte, identifier byte, requestAuthenticator [16]byte, secret []byte) error {
	if len(packet) < 20 || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return fmt.Errorf("invalid RADIUS response length")
	}
	if packet[1] != identifier {
		return fmt.Errorf("RADIUS response identifier mismatch")
	}
	expected := append([]byte(nil), packet...)
	copy(expected[4:20], requestAuthenticator[:])
	expected = append(expected, secret...)
	digest := md5.Sum(expected)
	if subtle.ConstantTimeCompare(packet[4:20], digest[:]) != 1 {
		return fmt.Errorf("invalid RADIUS response authenticator")
	}
	var value []byte
	for offset := 20; offset < len(packet); {
		if offset+2 > len(packet) {
			return fmt.Errorf("truncated attribute")
		}
		size := int(packet[offset+1])
		if size < 2 || offset+size > len(packet) {
			return fmt.Errorf("invalid attribute length")
		}
		if packet[offset] == 80 {
			if value != nil || size != 18 {
				return fmt.Errorf("invalid Message-Authenticator")
			}
			value = packet[offset+2 : offset+size]
			clear(expected[offset+2 : offset+size])
		}
		offset += size
	}
	mac := hmac.New(md5.New, secret)
	mac.Write(expected[:len(packet)])
	if !hmac.Equal(value, mac.Sum(nil)) {
		return fmt.Errorf("missing or invalid Message-Authenticator")
	}
	return nil
}
