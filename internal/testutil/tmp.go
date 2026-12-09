// Package testutil holds helpers shared by tests.
package testutil

import (
	"os"
	"testing"
	"time"
)

// TempDir is like t.TempDir but retries removal. On Windows, antivirus and
// indexers can hold SQLite files briefly after Close, which makes the plain
// t.TempDir cleanup fail intermittently.
func TempDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "expirivo-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for i := 0; i < 40; i++ {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Logf("could not remove %s", dir)
	})
	return dir
}
