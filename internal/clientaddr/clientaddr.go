// Package clientaddr carries the network address of a client in a context, so password checks made deep in
// the store (LDAP and RADIUS binds, re-verification) can be counted against the real address.
package clientaddr

import "context"

type key struct{}

// With returns ctx carrying the client's "host:port" (or bare host) address.
func With(ctx context.Context, remote string) context.Context {
	return context.WithValue(ctx, key{}, remote)
}

// From returns the address recorded by With, or "".
func From(ctx context.Context) string {
	remote, _ := ctx.Value(key{}).(string)
	return remote
}
