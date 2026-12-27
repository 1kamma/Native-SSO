//go:build unix

package main

// lockingPlatform is true where file locks and file modes work, which the server and the maintenance commands rely on.
const lockingPlatform = true
