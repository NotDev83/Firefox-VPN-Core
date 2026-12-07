package mobile

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// A crash ends the app's process before anything reaches the log: a Go
// panic prints only to stderr (logcat), and the app's own crashes, Java
// or native, are not seen by the core at all. Each is kept in a file in
// the data folder, and the next start writes it into the log, which is
// what users send.
const (
	// crashGo receives the Go runtime's fatal output (debug.SetCrashOutput).
	crashGo = "crash-go.txt"
	// crashApp is written by the app (CrashReport.kt): an uncaught Java
	// exception, and the exits Android recorded since the last start.
	crashApp = "crash-app.txt"
	// androidLog is written by the app in a diagnostic build: its own
	// lines at error level and above that Android's log kept from before
	// this start. On Android 10 and older it is the one place a native
	// crash's backtrace can be read from.
	androidLog = "android-log.txt"
	// crashLines is how much of each report reaches the log.
	crashLines = 300
)

// reportFiles are the files catchCrashes reads, in the log's order.
var reportFiles = []string{crashGo, crashApp, androidLog}

// crashOutput is the open crashGo file, kept for the life of the process.
var crashOutput *os.File

// catchCrashes reads the reports an earlier run left in dir, and sends the
// Go runtime's fatal output of this run to crashGo. It returns the reports,
// to be logged once the log is open (logCrashes).
func catchCrashes(dir string) map[string]string {
	reports := map[string]string{}
	for _, name := range reportFiles {
		path := filepath.Join(dir, name)
		if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) > 0 {
			reports[name] = string(data)
		}
		_ = os.Remove(path)
	}
	if crashOutput == nil {
		f, err := os.OpenFile(filepath.Join(dir, crashGo), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err == nil && debug.SetCrashOutput(f, debug.CrashOptions{}) == nil {
			crashOutput = f
		} else if f != nil {
			_ = f.Close()
		}
	}
	return reports
}

// logCrashes writes the reports catchCrashes found into the log.
func logCrashes(reports map[string]string) {
	for _, name := range reportFiles {
		text, ok := reports[name]
		if !ok {
			continue
		}
		lines := strings.Split(strings.TrimSpace(text), "\n")
		prefix := "crash| "
		if name == androidLog {
			// Errors, not always a crash: the lines say what they are.
			logx.Warn("Android's log before this start, this app's errors; it follows lines=%d", len(lines))
			prefix = "android| "
		} else {
			logx.Warn("the last run ended in a crash; its report follows file=%s lines=%d", name, len(lines))
		}
		if len(lines) > crashLines {
			lines = append(lines[:crashLines], "[... cut]")
		}
		for _, line := range lines {
			logx.Warn("%s%s", prefix, strings.TrimRight(line, "\r"))
		}
	}
}
