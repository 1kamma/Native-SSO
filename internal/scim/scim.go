// Package scim implements the wire format of SCIM 2.0 (RFC 7643/7644) for
// users and groups: resources, filters and PATCH operations.
package scim

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"nativesso/internal/domain"
)

const (
	SchemaUser      = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup     = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaList      = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaError     = "urn:ietf:params:scim:api:messages:2.0:Error"
	SchemaPatch     = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	ContentType     = "application/scim+json"
	MaxPageSize     = 200
	DefaultPageSize = 100
)

var filterPattern = regexp.MustCompile(`^\s*([A-Za-z][A-Za-z0-9.]*)\s+(?i:eq)\s+"((?:[^"\\]|\\.)*)"\s*$`)

// ParseFilter understands a single equality, such as userName eq "alice".
// It returns the attribute and unescaped value; an empty filter returns "".
func ParseFilter(filter string) (field, value string, err error) {
	if strings.TrimSpace(filter) == "" {
		return "", "", nil
	}
	m := filterPattern.FindStringSubmatch(filter)
	if m == nil {
		return "", "", fmt.Errorf("only single 'attribute eq \"value\"' filters are supported")
	}
	var unescaped string
	if err = json.Unmarshal([]byte(`"`+m[2]+`"`), &unescaped); err != nil {
		return "", "", fmt.Errorf("invalid filter value")
	}
	attr := m[1]
	for _, canonical := range []string{"userName", "externalId", "id", "displayName", "emails.value"} {
		if strings.EqualFold(attr, canonical) {
			return canonical, unescaped, nil
		}
	}
	return "", "", fmt.Errorf("filtering on %q is not supported", attr)
}

// ---- output ----

type meta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location"`
}

func UserResource(u domain.SCIMUser, base string) map[string]any {
	r := map[string]any{
		"schemas": []string{SchemaUser}, "id": u.ID, "userName": u.UserName, "displayName": u.DisplayName,
		"name": map[string]any{"formatted": u.DisplayName}, "active": u.Active,
		"meta": meta{"User", u.Created.UTC().Format("2006-01-02T15:04:05Z"), u.Modified.UTC().Format("2006-01-02T15:04:05Z"), base + "/Users/" + u.ID},
	}
	if u.ExternalID != "" {
		r["externalId"] = u.ExternalID
	}
	if u.Email != "" {
		r["emails"] = []map[string]any{{"value": u.Email, "type": "work", "primary": true}}
	}
	groups := []map[string]any{}
	for _, g := range u.Groups {
		groups = append(groups, map[string]any{"value": g.ID, "display": g.Name, "$ref": base + "/Groups/" + g.ID})
	}
	r["groups"] = groups
	return r
}

func GroupResource(g domain.SCIMGroup, base string) map[string]any {
	members := []map[string]any{}
	for _, m := range g.Members {
		members = append(members, map[string]any{"value": m.ID, "display": m.Name, "type": "User", "$ref": base + "/Users/" + m.ID})
	}
	r := map[string]any{"schemas": []string{SchemaGroup}, "id": g.ID, "displayName": g.DisplayName, "members": members,
		"meta": meta{ResourceType: "Group", Created: g.Created.UTC().Format("2006-01-02T15:04:05Z"), Location: base + "/Groups/" + g.ID}}
	if g.ExternalID != "" {
		r["externalId"] = g.ExternalID
	}
	return r
}

// ---- input ----

type email struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary"`
}

type userInput struct {
	UserName    *string                                            `json:"userName"`
	ExternalID  *string                                            `json:"externalId"`
	DisplayName *string                                            `json:"displayName"`
	Active      any                                                `json:"active"`
	Emails      []email                                            `json:"emails"`
	Name        *struct{ Formatted, GivenName, FamilyName string } `json:"name"`
}

// asBool accepts true/false and the strings some IdPs send ("True", "False").
func asBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(x) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func primaryEmail(list []email) *string {
	if len(list) == 0 {
		empty := ""
		return &empty
	}
	for _, e := range list {
		if e.Primary {
			v := e.Value
			return &v
		}
	}
	v := list[0].Value
	return &v
}

func (in userInput) change(replace bool) (domain.SCIMUserChange, error) {
	ch := domain.SCIMUserChange{UserName: in.UserName, ExternalID: in.ExternalID, DisplayName: in.DisplayName}
	if in.Active != nil {
		b, ok := asBool(in.Active)
		if !ok {
			return ch, fmt.Errorf("active must be a boolean")
		}
		ch.Active = &b
	}
	if in.Emails != nil || replace {
		ch.Email = primaryEmail(in.Emails)
	}
	if ch.DisplayName == nil && in.Name != nil && in.Name.Formatted != "" {
		ch.DisplayName = &in.Name.Formatted
	}
	return ch, nil
}

// UserFromJSON reads a POST/PUT body. For PUT (replace) a missing emails list clears the email.
func UserFromJSON(body []byte, replace bool) (domain.SCIMUserChange, error) {
	var in userInput
	if err := json.Unmarshal(body, &in); err != nil {
		return domain.SCIMUserChange{}, fmt.Errorf("invalid JSON: %w", err)
	}
	return in.change(replace)
}

type patchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

func readPatch(body []byte) ([]patchOp, error) {
	var req struct {
		Operations []patchOp `json:"Operations"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if len(req.Operations) == 0 {
		return nil, fmt.Errorf("no operations")
	}
	return req.Operations, nil
}

var emailPath = regexp.MustCompile(`(?i)^emails(\[.*\])?(\.value)?$`)

// UserPatch folds PATCH operations into one change. It accepts both explicit
// paths and the path-less form with an object value used by Azure AD and Okta.
func UserPatch(body []byte) (domain.SCIMUserChange, error) {
	ops, err := readPatch(body)
	if err != nil {
		return domain.SCIMUserChange{}, err
	}
	var in userInput
	for _, op := range ops {
		verb := strings.ToLower(op.Op)
		if verb != "add" && verb != "replace" && verb != "remove" {
			return domain.SCIMUserChange{}, fmt.Errorf("unsupported operation %q", op.Op)
		}
		path := strings.TrimSpace(op.Path)
		if path == "" {
			if verb == "remove" {
				return domain.SCIMUserChange{}, fmt.Errorf("remove needs a path")
			}
			if err = json.Unmarshal(op.Value, &in); err != nil {
				return domain.SCIMUserChange{}, fmt.Errorf("invalid value: %w", err)
			}
			continue
		}
		var str *string
		var raw any
		if len(op.Value) > 0 {
			_ = json.Unmarshal(op.Value, &raw)
		}
		if s, ok := raw.(string); ok {
			str = &s
		}
		empty := ""
		if verb == "remove" {
			str, raw = &empty, nil
		}
		switch {
		case strings.EqualFold(path, "userName"):
			if verb == "remove" {
				return domain.SCIMUserChange{}, fmt.Errorf("userName is required")
			}
			in.UserName = str
		case strings.EqualFold(path, "displayName"):
			in.DisplayName = str
		case strings.EqualFold(path, "externalId"):
			in.ExternalID = str
		case strings.EqualFold(path, "active"):
			if verb == "remove" {
				return domain.SCIMUserChange{}, fmt.Errorf("active cannot be removed")
			}
			in.Active = raw
		case emailPath.MatchString(path):
			if verb == "remove" {
				in.Emails = []email{}
			} else if str != nil {
				in.Emails = []email{{Value: *str, Primary: true}}
			} else if err = json.Unmarshal(op.Value, &in.Emails); err != nil {
				return domain.SCIMUserChange{}, fmt.Errorf("invalid emails value")
			}
		case strings.HasPrefix(strings.ToLower(path), "name."):
			// name sub-attributes are derived from displayName; accepted and ignored
		default:
			return domain.SCIMUserChange{}, fmt.Errorf("patching %q is not supported", op.Path)
		}
	}
	return in.change(false)
}

type member struct {
	Value string `json:"value"`
}

type groupInput struct {
	ExternalID  *string  `json:"externalId"`
	DisplayName *string  `json:"displayName"`
	Members     []member `json:"members"`
	hasMembers  bool
}

func ids(list []member) []string {
	out := []string{}
	for _, m := range list {
		if m.Value != "" {
			out = append(out, m.Value)
		}
	}
	return out
}

// GroupFromJSON reads a POST/PUT body; members replace the full list.
func GroupFromJSON(body []byte) (domain.SCIMGroupChange, error) {
	var in groupInput
	if err := json.Unmarshal(body, &in); err != nil {
		return domain.SCIMGroupChange{}, fmt.Errorf("invalid JSON: %w", err)
	}
	members := ids(in.Members)
	return domain.SCIMGroupChange{ExternalID: in.ExternalID, DisplayName: in.DisplayName, Members: &members}, nil
}

var memberFilterPath = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([^"]*)"\s*\]$`)

// GroupPatch folds PATCH operations on displayName, externalId and members.
func GroupPatch(body []byte) (domain.SCIMGroupChange, error) {
	ops, err := readPatch(body)
	if err != nil {
		return domain.SCIMGroupChange{}, err
	}
	var ch domain.SCIMGroupChange
	for _, op := range ops {
		verb := strings.ToLower(op.Op)
		if verb != "add" && verb != "replace" && verb != "remove" {
			return ch, fmt.Errorf("unsupported operation %q", op.Op)
		}
		path := strings.TrimSpace(op.Path)
		var list []member
		if len(op.Value) > 0 {
			_ = json.Unmarshal(op.Value, &list)
		}
		switch {
		case path == "" && verb != "remove":
			var in groupInput
			if err = json.Unmarshal(op.Value, &in); err != nil {
				return ch, fmt.Errorf("invalid value: %w", err)
			}
			if in.DisplayName != nil {
				ch.DisplayName = in.DisplayName
			}
			if in.ExternalID != nil {
				ch.ExternalID = in.ExternalID
			}
			if in.Members != nil {
				m := ids(in.Members)
				if verb == "replace" {
					ch.Members = &m
				} else {
					ch.Add = append(ch.Add, m...)
				}
			}
		case strings.EqualFold(path, "displayName") && verb != "remove":
			var s string
			if err = json.Unmarshal(op.Value, &s); err != nil {
				return ch, fmt.Errorf("displayName must be a string")
			}
			ch.DisplayName = &s
		case strings.EqualFold(path, "externalId"):
			var s string
			if verb != "remove" {
				if err = json.Unmarshal(op.Value, &s); err != nil {
					return ch, fmt.Errorf("externalId must be a string")
				}
			}
			ch.ExternalID = &s
		case strings.EqualFold(path, "members"):
			switch verb {
			case "replace":
				m := ids(list)
				ch.Members = &m
			case "add":
				ch.Add = append(ch.Add, ids(list)...)
			case "remove":
				if len(list) == 0 {
					m := []string{}
					ch.Members = &m
				} else {
					ch.Remove = append(ch.Remove, ids(list)...)
				}
			}
		case memberFilterPath.MatchString(path):
			if verb != "remove" {
				return ch, fmt.Errorf("a members filter path is only valid with remove")
			}
			ch.Remove = append(ch.Remove, memberFilterPath.FindStringSubmatch(path)[1])
		default:
			return ch, fmt.Errorf("patching %q is not supported", op.Path)
		}
	}
	return ch, nil
}
