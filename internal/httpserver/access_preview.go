package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"nativesso/internal/domain"
	protocol "nativesso/internal/oidc"
)

// releasedField is one claim, attribute or header an application would receive.
type releasedField struct {
	Name   string
	Values []string
}

// releasePreview is what the access test shows under "Data sent": the same values a sign-in would release now.
type releasePreview struct {
	Kind    string
	Subject string // the sub claim, the SAML NameID, or the proxy user header
	Format  string // NameID format, or the granted scope for OIDC
	Fields  []releasedField
	Notes   []string
}

const allOIDCScopes = "openid profile email groups offline_access"

// previewRelease builds the data the application would receive for the user, with the code paths a real sign-in
// uses (claim mappings, attribute mappings, identity headers).
func (h *handler) previewRelease(ctx context.Context, user domain.User, kind, id, requestedScope string) (*releasePreview, error) {
	switch kind {
	case domain.AppOIDC:
		client, err := h.backend.OIDCClient(ctx, id)
		if err != nil {
			return nil, err
		}
		allowed := allOIDCScopes
		if client.ScopesRestricted {
			allowed = client.AllowedScopes
		}
		p := &releasePreview{Kind: kind}
		wanted := strings.TrimSpace(requestedScope)
		if wanted == "" {
			wanted = allowed
		}
		var granted []string
		for _, s := range strings.Fields(wanted) {
			switch {
			case !protocol.ContainsScope(allOIDCScopes, s):
				p.Notes = append(p.Notes, fmt.Sprintf("Scope %q is not supported and is ignored.", s))
			case !protocol.ContainsScope(allowed, s):
				p.Notes = append(p.Notes, fmt.Sprintf("Scope %q is not allowed for this application, so it is not granted.", s))
			case !protocol.ContainsScope(strings.Join(granted, " "), s):
				granted = append(granted, s)
			}
		}
		scope := strings.Join(granted, " ")
		if !protocol.ContainsScope(scope, "openid") {
			p.Notes = append(p.Notes, "Without the openid scope the sign-in is refused.")
		}
		claims, err := h.backend.ResolveClaims(ctx, user, client.ID, scope)
		if err != nil {
			return nil, err
		}
		if protocol.ContainsScope(scope, "profile") {
			claims["preferred_username"], claims["name"] = user.Username, user.DisplayName
		}
		if protocol.ContainsScope(scope, "email") {
			if user.Email != "" {
				claims["email"], claims["email_verified"] = user.Email, user.EmailVerified
			} else {
				p.Notes = append(p.Notes, "The user has no email address, so no email claims are sent.")
			}
		}
		claims["sub"] = user.ID
		p.Subject, p.Format = user.ID, scope
		names := make([]string, 0, len(claims))
		for name := range claims {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p.Fields = append(p.Fields, releasedField{Name: name, Values: claimValues(claims[name])})
		}
		if user.Email != "" && !user.EmailVerified && protocol.ContainsScope(scope, "email") {
			p.Notes = append(p.Notes, "email_verified is false: applications such as Vaultwarden refuse the sign-in. Accept or verify the address under Email verification.")
		}
		p.Notes = append(p.Notes, "The ID token and userinfo carry these claims. The ID token also has iss, aud, exp, iat, auth_time and the nonce.")
		return p, nil
	case domain.AppSAML:
		sp, err := h.backend.SAMLServiceProvider(ctx, id)
		if err != nil {
			return nil, err
		}
		groups, err := h.backend.UserGroupNames(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		var directory []domain.DirectoryAttribute
		for _, m := range sp.Attributes {
			if strings.HasPrefix(m.Source, "ldap_") {
				if directory, err = h.backend.UserDirectoryAttributes(ctx, user.ID); err != nil {
					return nil, err
				}
				break
			}
		}
		attrs, order := samlAttributes(user, groups, directory, sp.Attributes)
		p := &releasePreview{Kind: kind, Subject: user.ID, Format: "persistent"}
		if sp.VerifiedEmailOnly && !user.EmailVerified {
			p.Notes = append(p.Notes, "This provider releases only verified email addresses and this user's address is not verified: no email is sent and the NameID is the persistent user ID.")
			user.Email = ""
		} else if sp.NameIDFormat == "email" {
			p.Subject, p.Format = user.Email, "emailAddress"
			if user.Email == "" {
				p.Notes = append(p.Notes, "This provider wants the email address as NameID and the user has none: the sign-in is refused.")
			}
		}
		for _, name := range order {
			p.Fields = append(p.Fields, releasedField{Name: name, Values: attrs[name]})
		}
		if len(sp.Attributes) == 0 {
			p.Notes = append(p.Notes, "No attribute mappings are set, so the default attributes are sent.")
		}
		return p, nil
	case domain.AppProxy:
		groups, err := h.backend.UserGroupNames(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		header := http.Header{}
		h.setIdentityHeaders(header, user, groups)
		p := &releasePreview{Kind: kind, Subject: user.Username, Format: "headers"}
		names := make([]string, 0, len(header))
		for name := range header {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p.Fields = append(p.Fields, releasedField{Name: name, Values: header.Values(name)})
		}
		p.Notes = append(p.Notes, "These headers are added to every request passed to the application; the same headers sent by the browser are removed first.")
		return p, nil
	}
	return nil, fmt.Errorf("unknown application kind")
}

// claimValues shows a claim as one line per value: strings as they are, everything else as JSON.
func claimValues(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		if len(x) == 0 {
			return []string{"[] (empty list)"}
		}
		return x
	case []any:
		if len(x) == 0 {
			return []string{"[] (empty list)"}
		}
		out := make([]string, 0, len(x))
		for _, item := range x {
			out = append(out, claimValues(item)...)
		}
		return out
	}
	b, err := json.Marshal(v)
	if err != nil {
		return []string{fmt.Sprint(v)}
	}
	return []string{string(b)}
}
