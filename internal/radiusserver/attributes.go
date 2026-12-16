package radiusserver

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

type attrKind int

const (
	kindString attrKind = iota
	kindInteger
	kindIPv4
)

type attrDef struct {
	code byte
	kind attrKind
}

// replyAttributes are the standard attributes an administrator may attach to
// Access-Accept. Vendor-specific attributes use the form "vendor:type:value".
var replyAttributes = map[string]attrDef{
	"Filter-Id":            {11, kindString},
	"Reply-Message":        {18, kindString},
	"Class":                {25, kindString},
	"Session-Timeout":      {27, kindInteger},
	"Idle-Timeout":         {28, kindInteger},
	"Framed-IP-Address":    {8, kindIPv4},
	"Framed-Pool":          {88, kindString},
	"Service-Type":         {6, kindInteger},
	"Acct-Interim-Interval": {85, kindInteger},
}

// ReplyAttributeNames lists the supported attribute names for administrators.
func ReplyAttributeNames() []string {
	names := []string{"Vendor-Specific"}
	for name := range replyAttributes { names = append(names, name) }
	return names
}

func attribute(code byte, value []byte) ([]byte, error) {
	if len(value) > 253 { return nil, fmt.Errorf("attribute value is longer than 253 bytes") }
	return append([]byte{code, byte(len(value) + 2)}, value...), nil
}

// EncodeReplyAttribute validates and encodes one reply attribute.
func EncodeReplyAttribute(name, value string) ([]byte, error) {
	if name == "Vendor-Specific" {
		parts := strings.SplitN(value, ":", 3)
		if len(parts) != 3 { return nil, fmt.Errorf("vendor-specific values look like vendor:type:value, for example 14988:3:admins") }
		vendor, err1 := strconv.ParseUint(parts[0], 10, 32)
		vtype, err2 := strconv.ParseUint(parts[1], 10, 8)
		if err1 != nil || err2 != nil || vtype == 0 || parts[2] == "" || len(parts[2]) > 247 { return nil, fmt.Errorf("invalid vendor-specific attribute") }
		inner := append([]byte{byte(vtype), byte(len(parts[2]) + 2)}, parts[2]...)
		data := binary.BigEndian.AppendUint32(nil, uint32(vendor))
		return attribute(26, append(data, inner...))
	}
	def, ok := replyAttributes[name]
	if !ok { return nil, fmt.Errorf("unsupported attribute %q", name) }
	switch def.kind {
	case kindInteger:
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil { return nil, fmt.Errorf("%s needs a whole number", name) }
		return attribute(def.code, binary.BigEndian.AppendUint32(nil, uint32(n)))
	case kindIPv4:
		ip := net.ParseIP(value).To4()
		if ip == nil { return nil, fmt.Errorf("%s needs an IPv4 address", name) }
		return attribute(def.code, ip)
	}
	if value == "" { return nil, fmt.Errorf("%s needs a value", name) }
	return attribute(def.code, []byte(value))
}
