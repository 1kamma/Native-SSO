package ldapserver

import (
	"fmt"
	"strings"
)

// Search filters come from unauthenticated or lightly authenticated clients, so
// they are parsed once into a bounded tree instead of being re-decoded from BER
// for every directory entry.
const (
	maxFilterNodes = 256
	maxFilterBytes = 8 * 1024
)

type substringPiece struct {
	kind  byte // 0x80 initial, 0x81 any, 0x82 final
	value string
}

type filterNode struct {
	tag      byte
	attr     string
	value    string // lower-cased assertion value for equality
	pieces   []substringPiece
	children []*filterNode
}

// parseFilter validates and decodes a BER filter. It rejects filters that are
// too large, too deep or have too many nodes, and unknown filter types.
func parseFilter(root element) (*filterNode, error) {
	if len(root.value) > maxFilterBytes {
		return nil, fmt.Errorf("filter too large")
	}
	nodes := 0
	var walk func(el element, depth int) (*filterNode, error)
	walk = func(el element, depth int) (*filterNode, error) {
		if depth > maxFilterDepth {
			return nil, fmt.Errorf("filter too deep")
		}
		if nodes++; nodes > maxFilterNodes {
			return nil, fmt.Errorf("filter too complex")
		}
		node := &filterNode{tag: el.tag}
		switch el.tag {
		case 0x87: // present
			node.attr = strings.ToLower(string(el.value))
		case 0xa3: // equalityMatch
			parts, err := children(el.value)
			if err != nil || len(parts) != 2 {
				return nil, fmt.Errorf("malformed equality filter")
			}
			node.attr, node.value = strings.ToLower(string(parts[0].value)), strings.ToLower(string(parts[1].value))
		case 0xa4: // substrings
			parts, err := children(el.value)
			if err != nil || len(parts) != 2 {
				return nil, fmt.Errorf("malformed substring filter")
			}
			node.attr = strings.ToLower(string(parts[0].value))
			pieces, err := children(parts[1].value)
			if err != nil || len(pieces) > 16 {
				return nil, fmt.Errorf("malformed substring filter")
			}
			for _, piece := range pieces {
				node.pieces = append(node.pieces, substringPiece{kind: piece.tag, value: strings.ToLower(string(piece.value))})
			}
		case 0xa0, 0xa1: // and, or
			parts, err := children(el.value)
			if err != nil {
				return nil, err
			}
			for _, part := range parts {
				child, err := walk(part, depth+1)
				if err != nil {
					return nil, err
				}
				node.children = append(node.children, child)
			}
		case 0xa2: // not
			parts, err := children(el.value)
			if err != nil || len(parts) != 1 {
				return nil, fmt.Errorf("malformed not filter")
			}
			child, err := walk(parts[0], depth+1)
			if err != nil {
				return nil, err
			}
			node.children = []*filterNode{child}
		default:
			// Unsupported filters (extensible match, ordering) never match.
		}
		return node, nil
	}
	return walk(root, 0)
}

// match reports whether an entry satisfies the filter. A nil filter matches everything. Filter items the server
// does not support evaluate to Undefined (RFC 4511 4.5.1.7), which is not a match, and stays Undefined under (!...).
func (n *filterNode) match(values attributes) bool {
	if n == nil {
		return true
	}
	return n.eval(values) == triTrue
}

type tri int

const (
	triFalse tri = iota
	triTrue
	triUndefined
)

func boolTri(b bool) tri {
	if b {
		return triTrue
	}
	return triFalse
}

func (n *filterNode) eval(values attributes) tri {
	switch n.tag {
	case 0x87:
		_, ok := attribute(values, n.attr)
		return boolTri(ok)
	case 0xa3:
		actual, ok := attribute(values, n.attr)
		if !ok {
			return triFalse
		}
		for _, value := range actual {
			if strings.ToLower(value) == n.value {
				return triTrue
			}
		}
		return triFalse
	case 0xa4:
		actual, ok := attribute(values, n.attr)
		if !ok {
			return triFalse
		}
		for _, value := range actual {
			if substringMatches(strings.ToLower(value), n.pieces) {
				return triTrue
			}
		}
		return triFalse
	case 0xa0:
		result := triTrue
		for _, child := range n.children {
			switch child.eval(values) {
			case triFalse:
				return triFalse
			case triUndefined:
				result = triUndefined
			}
		}
		return result
	case 0xa1:
		result := triFalse
		for _, child := range n.children {
			switch child.eval(values) {
			case triTrue:
				return triTrue
			case triUndefined:
				result = triUndefined
			}
		}
		return result
	case 0xa2:
		if len(n.children) != 1 {
			return triFalse
		}
		switch n.children[0].eval(values) {
		case triTrue:
			return triFalse
		case triFalse:
			return triTrue
		}
		return triUndefined
	}
	return triUndefined
}

func substringMatches(v string, pieces []substringPiece) bool {
	for _, piece := range pieces {
		switch piece.kind {
		case 0x80:
			if !strings.HasPrefix(v, piece.value) {
				return false
			}
			v = v[len(piece.value):]
		case 0x81:
			i := strings.Index(v, piece.value)
			if i < 0 {
				return false
			}
			v = v[i+len(piece.value):]
		case 0x82:
			if !strings.HasSuffix(v, piece.value) {
				return false
			}
		}
	}
	return true
}
