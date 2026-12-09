//go:build !linux && !darwin

package server

import "os"

// fdPath is unsupported here; callers fall back to resolving the name.
func fdPath(*os.File) (string, bool) { return "", false }

// pathByOpening is whether resolve opens an entry to learn its path.
const pathByOpening = false

// storedName is unsupported here: names stay as they are spelled.
func storedName(*os.Root, string) (string, bool) { return "", false }

// otherSpellings is unsupported here: what checkNames found for the served
// folder holds for everything in it.
func otherSpellings(*os.Root, string, *os.File, bool) bool { return false }
