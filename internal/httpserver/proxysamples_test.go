package httpserver

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CR-8: the proxy samples must not pass client-supplied host and address headers through to NativeSSO.
func TestProxySamplesOverwriteForwardedHeaders(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "proxy", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	nginx := read("nginx-proxy-mode.conf")
	for _, want := range []string{"proxy_set_header X-Forwarded-For $remote_addr;", "proxy_set_header X-Forwarded-Host $http_host;", `proxy_set_header X-Original-URL "";`} {
		if !strings.Contains(nginx, want) {
			t.Errorf("nginx sample lacks %q", want)
		}
	}
	envoy := read("envoy-ext-authz.yaml")
	for _, want := range []string{"use_remote_address: true", "xff_num_trusted_hops: 0", "request_headers_to_remove: [x-forwarded-host, x-original-url"} {
		if !strings.Contains(envoy, want) {
			t.Errorf("envoy sample lacks %q", want)
		}
	}
}
