// Package scimsource reads users and groups from an external SCIM 2.0 server.
package scimsource

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"nativesso/internal/debugtrace"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/safehttp"
)

const (
	pageSize     = 100
	maxResources = 50000
	maxBody      = 16 << 20
	// maxTotalBytes bounds what one fetch accepts across every page, and maxFieldBytes any one identifier or name.
	maxTotalBytes = 64 << 20
	maxFieldBytes = 256
)

var client = func() *http.Client {
	c := safehttp.New(30 * time.Second)
	c.Transport = debugtrace.ContextTransport(c.Transport)
	return c
}()

// Validate checks the base URL and token.
func Validate(source domain.SCIMSource) error {
	u, err := url.Parse(strings.TrimSpace(source.BaseURL))
	if err != nil || u.RawQuery != "" {
		return fmt.Errorf("base URL must be an absolute URL without credentials or query")
	}
	if err = safehttp.CheckURL(strings.TrimSpace(source.BaseURL)); err != nil {
		return fmt.Errorf("base URL: %w", err)
	}
	if strings.TrimSpace(source.Token) == "" {
		return fmt.Errorf("a bearer token is required")
	}
	return nil
}

func get(ctx context.Context, source domain.SCIMSource, path string, query url.Values, into any) error {
	ctx = debugtrace.WithSource(ctx, source.ID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(source.BaseURL, "/")+path+"?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+source.Token)
	req.Header.Set("Accept", "application/scim+json, application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s answered %s", path, resp.Status)
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(into); err != nil {
		return fmt.Errorf("%s returned invalid JSON: %w", path, err)
	}
	return nil
}

type page struct {
	TotalResults int               `json:"totalResults"`
	Resources    []json.RawMessage `json:"Resources"`
}

// paged walks a collection with startIndex/count until it is exhausted.
func paged(ctx context.Context, source domain.SCIMSource, path string, each func(json.RawMessage) error) error {
	seen, total := 0, 0
	for start := 1; seen < maxResources; {
		var p page
		if err := get(ctx, source, path, url.Values{"startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(pageSize)}}, &p); err != nil {
			return err
		}
		for _, raw := range p.Resources {
			if total += len(raw); total > maxTotalBytes {
				return fmt.Errorf("%s is larger than %d MiB", path, maxTotalBytes>>20)
			}
			if err := each(raw); err != nil {
				return err
			}
		}
		seen += len(p.Resources)
		start += len(p.Resources)
		if len(p.Resources) == 0 || seen >= p.TotalResults {
			return nil
		}
	}
	return fmt.Errorf("%s has more than %d resources", path, maxResources)
}

// Fetch reads every user and group from the source.
func Fetch(ctx context.Context, source domain.SCIMSource) (domain.SCIMSnapshot, error) {
	if err := Validate(source); err != nil {
		return domain.SCIMSnapshot{}, err
	}
	var snap domain.SCIMSnapshot
	ids := map[string]bool{}
	err := paged(ctx, source, "/Users", func(raw json.RawMessage) error {
		var r struct {
			ID, UserName, DisplayName string
			Active                    *bool
			Emails                    []struct {
				Value   string
				Primary bool
			}
			Name struct{ Formatted string }
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("invalid user: %w", err)
		}
		if r.ID == "" || strings.TrimSpace(r.UserName) == "" {
			return fmt.Errorf("a user lacks id or userName")
		}
		if len(r.ID) > maxFieldBytes || len(r.UserName) > maxFieldBytes {
			return fmt.Errorf("a user id or userName is longer than %d bytes", maxFieldBytes)
		}
		r.DisplayName, r.Name.Formatted = clip(r.DisplayName), clip(r.Name.Formatted)
		if ids[r.ID] {
			return fmt.Errorf("duplicate user id %q", r.ID)
		}
		ids[r.ID] = true
		u := domain.SCIMRemoteUser{ID: r.ID, UserName: strings.TrimSpace(r.UserName), DisplayName: r.DisplayName, Active: r.Active == nil || *r.Active}
		if u.DisplayName == "" {
			u.DisplayName = r.Name.Formatted
		}
		if u.DisplayName == "" {
			u.DisplayName = u.UserName
		}
		for _, e := range r.Emails {
			if u.Email == "" || e.Primary {
				u.Email = clip(e.Value)
			}
		}
		snap.Users = append(snap.Users, u)
		return nil
	})
	if err != nil {
		return domain.SCIMSnapshot{}, err
	}
	gids := map[string]bool{}
	err = paged(ctx, source, "/Groups", func(raw json.RawMessage) error {
		var r struct {
			ID, DisplayName string
			Members         []struct{ Value string }
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("invalid group: %w", err)
		}
		if r.ID == "" || strings.TrimSpace(r.DisplayName) == "" {
			return fmt.Errorf("a group lacks id or displayName")
		}
		if len(r.ID) > maxFieldBytes || len(r.DisplayName) > maxFieldBytes {
			return fmt.Errorf("a group id or displayName is longer than %d bytes", maxFieldBytes)
		}
		if gids[r.ID] {
			return fmt.Errorf("duplicate group id %q", r.ID)
		}
		gids[r.ID] = true
		g := domain.SCIMRemoteGroup{ID: r.ID, DisplayName: strings.TrimSpace(r.DisplayName)}
		for _, m := range r.Members {
			if m.Value != "" && len(m.Value) <= maxFieldBytes {
				g.MemberIDs = append(g.MemberIDs, m.Value)
			}
		}
		snap.Groups = append(snap.Groups, g)
		return nil
	})
	if err != nil {
		return domain.SCIMSnapshot{}, err
	}
	return snap, nil
}

// clip shortens an attribute a remote server controls.
func clip(v string) string {
	if len(v) > maxFieldBytes {
		return strings.ToValidUTF8(v[:maxFieldBytes], "")
	}
	return v
}
