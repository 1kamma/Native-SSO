package store

import "context"

type requestMetaKey struct{}

// WithRequestMeta attaches request details (user agent, request ID, client
// certificate, ...) to a context; Audit stores them with every event.
func WithRequestMeta(ctx context.Context, meta map[string]string) context.Context {
	return context.WithValue(ctx, requestMetaKey{}, meta)
}

// RequestMetaFrom returns the request details attached by WithRequestMeta.
func RequestMetaFrom(ctx context.Context) (map[string]string, bool) {
	meta, ok := ctx.Value(requestMetaKey{}).(map[string]string)
	return meta, ok
}
