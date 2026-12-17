//go:build !linux && !windows

package security

import "testing"

// On other Unix systems the system reaper collects orphaned descendants.
func adoptTestOrphans(t *testing.T) {}
