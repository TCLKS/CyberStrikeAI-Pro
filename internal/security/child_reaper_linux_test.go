package security

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// These two serial tests intentionally orphan a grandchild. In a container,
// PID 1 may not reap it. Adopt it for the test so we can wait for that exact
// PID without weakening the assertion that it has disappeared.
func adoptTestOrphans(t *testing.T) {
	t.Helper()
	var previous int32
	if _, _, errno := unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&previous)), 0, 0, 0, 0); errno != 0 {
		t.Fatalf("read subreaper flag: %v", errno)
	}
	if previous != 0 {
		return
	}
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatalf("adopt orphaned test children: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0); err != nil {
			t.Errorf("restore subreaper flag: %v", err)
		}
	})
}
