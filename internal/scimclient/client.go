// Package scimclient provisions users and groups into an application's SCIM 2.0 endpoint (RFC 7643/7644). It is the
// outbound counterpart of internal/scimsource (which reads from a SCIM server) and of the SCIM provider NativeSSO serves.
package scimclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/safehttp"
)

const (
	schemaUser  = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaPatch = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	maxBody     = 1 << 20
)

var client = safehttp.New(30 * time.Second)

// Target is an application's SCIM endpoint.
type Target struct{ BaseURL, Token string }

// User is what is provisioned for one person. No password is ever sent.
type User struct {
	ExternalID, UserName, DisplayName, Email string
	Active                                   bool
}

// Group is a group with the remote ids of its provisioned members.
type Group struct {
	ExternalID, DisplayName string
	MemberRemoteIDs         []string
}

// Error is a failed request. Transport marks failures where the server could not be reached or answered 5xx, which are
// worth retrying and, repeated, mean the target is down; others (4xx) concern one resource.
type Error struct {
	Status    int
	Message   string
	Transport bool
}

func (e *Error) Error() string { return e.Message }

// Validate checks the base URL and token.
func Validate(t Target) error {
	raw := strings.TrimSpace(t.BaseURL)
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("the base URL must be an absolute URL without credentials, query or fragment")
	}
	if err = safehttp.CheckURL(raw); err != nil {
		return fmt.Errorf("base URL: %w", err)
	}
	if strings.TrimSpace(t.Token) == "" {
		return fmt.Errorf("a bearer token is required")
	}
	return nil
}

func (t Target) endpoint(path string) string {
	return strings.TrimRight(strings.TrimSpace(t.BaseURL), "/") + path
}

// do sends one request and returns the response body. A non-2xx status is an *Error carrying a short, token-free message.
func (t Target) do(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.endpoint(path), reader)
	if err != nil {
		return nil, 0, &Error{Message: "invalid request", Transport: false}
	}
	req.Header.Set("Authorization", "Bearer "+t.Token)
	req.Header.Set("Accept", "application/scim+json, application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	resp, err := client.Do(req)
	if err != nil {
		// The URL and token must not end up in logs or in the status shown to administrators.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, 0, &Error{Message: fmt.Sprintf("%s %s: %v", method, path, err), Transport: true}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		detail := serverDetail(data)
		message := fmt.Sprintf("%s %s answered %s", method, path, resp.Status)
		if detail != "" {
			message += ": " + detail
		}
		return data, resp.StatusCode, &Error{Status: resp.StatusCode, Message: message, Transport: resp.StatusCode >= 500}
	}
	return data, resp.StatusCode, nil
}

// serverDetail extracts the "detail" of a SCIM error, shortened.
func serverDetail(data []byte) string {
	var e struct {
		Detail string `json:"detail"`
	}
	if json.Unmarshal(data, &e) != nil {
		return ""
	}
	if len(e.Detail) > 200 {
		return e.Detail[:200]
	}
	return e.Detail
}

func userBody(u User) map[string]any {
	body := map[string]any{"schemas": []string{schemaUser}, "externalId": u.ExternalID, "userName": u.UserName, "displayName": u.DisplayName, "active": u.Active,
		"name": map[string]any{"formatted": u.DisplayName}}
	if u.Email != "" {
		body["emails"] = []map[string]any{{"value": u.Email, "primary": true, "type": "work"}}
	}
	return body
}

func groupBody(g Group) map[string]any {
	members := make([]map[string]any, 0, len(g.MemberRemoteIDs))
	for _, id := range g.MemberRemoteIDs {
		members = append(members, map[string]any{"value": id})
	}
	return map[string]any{"schemas": []string{schemaGroup}, "externalId": g.ExternalID, "displayName": g.DisplayName, "members": members}
}

func idOf(data []byte) (string, error) {
	var r struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &r); err != nil || r.ID == "" {
		return "", &Error{Message: "the server's answer has no id"}
	}
	return r.ID, nil
}

// Test checks that the endpoint answers SCIM and accepts the token.
func Test(ctx context.Context, t Target) (string, error) {
	if err := Validate(t); err != nil {
		return "", err
	}
	if _, _, err := t.do(ctx, http.MethodGet, "/ServiceProviderConfig", nil); err != nil {
		// ServiceProviderConfig is optional in practice; a listing proves the token and the endpoint just as well.
		var e *Error
		if !errors.As(err, &e) || e.Transport || e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden {
			return "", err
		}
	}
	data, _, err := t.do(ctx, http.MethodGet, "/Users?count=1&startIndex=1", nil)
	if err != nil {
		return "", err
	}
	var list struct {
		TotalResults int `json:"totalResults"`
	}
	if json.Unmarshal(data, &list) != nil {
		return "", fmt.Errorf("/Users did not return a SCIM list")
	}
	return fmt.Sprintf("connected; the application holds %d users", list.TotalResults), nil
}

// scimFilterQuote quotes a value for a SCIM filter (RFC 7644 3.4.2.2): backslash and double quote are escaped.
func scimFilterQuote(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

// findUserByName looks a user up by userName, for the case where one already exists on the other side. It returns the
// remote id and the externalId the remote account carries.
func (t Target) findUserByName(ctx context.Context, userName string) (id, externalID string, err error) {
	q := url.Values{"filter": {"userName eq " + scimFilterQuote(userName)}, "count": {"2"}}
	data, _, err := t.do(ctx, http.MethodGet, "/Users?"+q.Encode(), nil)
	if err != nil {
		return "", "", err
	}
	var list struct {
		Resources []struct {
			ID         string `json:"id"`
			ExternalID string `json:"externalId"`
		} `json:"Resources"`
	}
	if json.Unmarshal(data, &list) != nil || len(list.Resources) != 1 {
		return "", "", &Error{Message: fmt.Sprintf("a user named %q exists in the application but could not be matched", userName), Status: http.StatusConflict}
	}
	return list.Resources[0].ID, list.Resources[0].ExternalID, nil
}

// CreateUser creates the user and returns the remote id. If the application already has a user with that userName
// (a 409) it is adopted only when that account's externalId is this user's id, which means an earlier run of this
// service created it. Any other account is never taken over: it may be an administrator or a deliberately disabled
// account, and overwriting its email would let whoever picked the name reset its password.
func CreateUser(ctx context.Context, t Target, u User) (string, error) {
	data, _, err := t.do(ctx, http.MethodPost, "/Users", userBody(u))
	if err == nil {
		return idOf(data)
	}
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusConflict {
		id, externalID, lookupErr := t.findUserByName(ctx, u.UserName)
		if lookupErr != nil {
			return "", lookupErr
		}
		if u.ExternalID == "" || externalID != u.ExternalID {
			return "", &Error{Message: fmt.Sprintf("conflict: an account named %q already exists in the application and is not managed by NativeSSO; resolve it there or rename the user", u.UserName), Status: http.StatusConflict}
		}
		return id, UpdateUser(ctx, t, id, u)
	}
	return "", err
}

// UpdateUser replaces the user's attributes.
func UpdateUser(ctx context.Context, t Target, remoteID string, u User) error {
	_, _, err := t.do(ctx, http.MethodPut, "/Users/"+url.PathEscape(remoteID), userBody(u))
	return err
}

// DeactivateUser switches the account off without deleting it. A PATCH is tried first; a server that does not support it
// gets the whole resource back with active=false.
func DeactivateUser(ctx context.Context, t Target, u User, remoteID string) error {
	patch := map[string]any{"schemas": []string{schemaPatch}, "Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}}}
	_, _, err := t.do(ctx, http.MethodPatch, "/Users/"+url.PathEscape(remoteID), patch)
	var e *Error
	if err != nil && errors.As(err, &e) && (e.Status == http.StatusNotImplemented || e.Status == http.StatusMethodNotAllowed || e.Status == http.StatusBadRequest) {
		u.Active = false
		return UpdateUser(ctx, t, remoteID, u)
	}
	return err
}

// DeleteUser removes the account. A user that is already gone counts as deleted.
func DeleteUser(ctx context.Context, t Target, remoteID string) error {
	_, _, err := t.do(ctx, http.MethodDelete, "/Users/"+url.PathEscape(remoteID), nil)
	return ignoreMissing(err)
}

func ignoreMissing(err error) error {
	var e *Error
	if err != nil && errors.As(err, &e) && e.Status == http.StatusNotFound {
		return nil
	}
	return err
}

// CreateGroup creates the group and returns the remote id.
func CreateGroup(ctx context.Context, t Target, g Group) (string, error) {
	data, _, err := t.do(ctx, http.MethodPost, "/Groups", groupBody(g))
	if err != nil {
		return "", err
	}
	return idOf(data)
}

// UpdateGroup replaces the group's name and members.
func UpdateGroup(ctx context.Context, t Target, remoteID string, g Group) error {
	_, _, err := t.do(ctx, http.MethodPut, "/Groups/"+url.PathEscape(remoteID), groupBody(g))
	return err
}

// DeleteGroup removes the group. One that is already gone counts as deleted.
func DeleteGroup(ctx context.Context, t Target, remoteID string) error {
	_, _, err := t.do(ctx, http.MethodDelete, "/Groups/"+url.PathEscape(remoteID), nil)
	return ignoreMissing(err)
}
