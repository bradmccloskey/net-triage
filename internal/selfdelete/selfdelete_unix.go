//go:build !windows

// Package selfdelete removes the running executable — announced cleanup
// hygiene, never stealth. Best-effort; the report always stays.
package selfdelete

import "os"

// Remove unlinks the running binary (fine on unix while executing).
func Remove(path string) error { return os.Remove(path) }
