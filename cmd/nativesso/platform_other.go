//go:build !unix

package main

// lockingPlatform is false where there is no flock and files have no meaningful modes (Windows): backup, restore and
// key rotation could not be excluded from a running server, and the env file mode check cannot pass (RG-16).
const lockingPlatform = false
