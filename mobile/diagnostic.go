package mobile

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// diagnostic is set ("1") in a build made to find out why the app closes
// on some phones (scripts/build-android.ps1 -Diagnostic): the core also
// writes its log to files, and a start after a run that never stopped puts
// that run's last lines into the log users send. An ordinary build keeps
// the log in memory only: Android ends an idle app's process without a
// stop, and every start would repeat the last run's lines.
var diagnostic string

// Diagnostic reports whether this is a diagnostic build, for the app's
// own diagnostics (CrashReport.kt).
func Diagnostic() bool { return diagnostic == "1" }

// runningMarker is a file that exists while the core runs; found at a
// start, it says the last run ended without Stop: the process was killed,
// or crashed.
const runningMarker = "core-running"

// previousLines is how many of a run that never stopped reach the log.
const previousLines = 150

// logFileOn is set once the log goes to files too (once per process).
var logFileOn bool

// startDiagnostics runs before the daemon is made: it reads the last lines
// of a run that never stopped, turns the log files on, and marks this run
// as running. It returns those lines for logDiagnostics.
func startDiagnostics(dir, logDir string) []string {
	if diagnostic != "1" {
		return nil
	}
	marker := filepath.Join(dir, runningMarker)
	var lines []string
	if _, err := os.Stat(marker); err == nil {
		lines = lastRunLines(logDir, previousLines)
	}
	if !logFileOn {
		logFileOn = logx.EnableFile(logDir, false)
	}
	_ = os.WriteFile(marker, []byte("1"), 0o600)
	return lines
}

// logDiagnostics says this is a diagnostic build, and writes the last
// lines of the run that never stopped.
func logDiagnostics(lines []string) {
	if diagnostic != "1" {
		return
	}
	logx.Info("diagnostic build: the log is kept in files, and a run that ends without stopping is shown at the next start")
	if len(lines) == 0 {
		return
	}
	logx.Warn("the last run ended without stopping (killed or crashed); its last %d lines follow", len(lines))
	for _, line := range lines {
		logx.Warn("last run| %s", line)
	}
}

// stopDiagnostics marks the run as stopped.
func stopDiagnostics(dir string) {
	if diagnostic == "1" {
		_ = os.Remove(filepath.Join(dir, runningMarker))
	}
}

// lastRunLines is up to n of the last lines of the newest log file in
// logDir, from the last run's start on.
func lastRunLines(logDir string, n int) []string {
	entries, err := os.ReadDir(logDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".log") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names) // the day is in the name
	f, err := os.Open(filepath.Join(logDir, names[len(names)-1]))
	if err != nil {
		return nil
	}
	defer f.Close()
	const tail = 128 << 10
	if info, err := f.Stat(); err == nil && info.Size() > tail {
		_, _ = f.Seek(info.Size()-tail, io.SeekStart)
	}
	data, _ := io.ReadAll(f)
	if i := bytes.LastIndex(data, []byte("service starting ")); i >= 0 {
		if j := bytes.LastIndexByte(data[:i], '\n'); j >= 0 {
			data = data[j+1:]
		} else {
			data = data[i:]
		}
	}
	lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r")
	}
	return lines
}
