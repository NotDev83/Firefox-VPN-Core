package mobile

import (
	"os"
	"path/filepath"
	"testing"
)

// The tests keep the test process's own crash output: a crash file kept
// open in a test's folder could not be removed with it.
func TestMain(m *testing.M) {
	crashOutput = os.Stderr
	os.Exit(m.Run())
}

// The reports an earlier run left are read once and removed.
func TestCatchCrashes(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, crashGo), []byte("panic: boom\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, crashApp), []byte("  \n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, androidLog), []byte("F libc: Fatal signal 11\n"), 0o600)
	reports := catchCrashes(dir)
	if reports[crashGo] != "panic: boom\n" || reports[androidLog] == "" || len(reports) != 2 {
		t.Fatalf("%q", reports)
	}
	if again := catchCrashes(dir); len(again) != 0 {
		t.Fatalf("read twice: %q", again)
	}
	logCrashes(reports)
}
