package store

import (
	"testing"

	"nativesso/internal/socialoidc"
)

func TestSocialUsernameIsPrefixedPerSource(t *testing.T) {
	cases := []struct {
		source string
		claims socialoidc.Claims
		want   string
	}{
		{"GitLab", socialoidc.Claims{PreferredUsername: "jdoe"}, "gitlab-jdoe"},
		{"GitLab", socialoidc.Claims{Email: "ceo@example.com"}, "gitlab-ceo"},
		{"A very long source name", socialoidc.Claims{PreferredUsername: "x"}, "a-very-long-x"},
		{"!!!", socialoidc.Claims{PreferredUsername: "root"}, "ext-root"},
		{"GitLab", socialoidc.Claims{}, "gitlab-user"},
	}
	for _, c := range cases {
		if got := socialUsername(c.source, c.claims); got != c.want {
			t.Errorf("socialUsername(%q, %+v) = %q, want %q", c.source, c.claims, got, c.want)
		}
	}
}
