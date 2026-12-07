package sysinfo

import (
	"runtime"
	"strings"
	"testing"
)

func TestOSNamesThisSystem(t *testing.T) {
	got := OS()
	t.Logf("OS() = %q", got)
	want := map[string]string{"windows": "Windows", "darwin": "macOS"}[runtime.GOOS]
	if runtime.GOOS == "linux" && got == "" {
		t.Fatal("no name on Linux")
	}
	if want != "" && !strings.Contains(got, want) {
		t.Fatalf("OS() = %q, want it to name %s", got, want)
	}
}

func TestOSReleaseName(t *testing.T) {
	cases := map[string]string{
		"NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n": "Ubuntu 24.04.1 LTS",
		"# comment\nNAME=Alpine Linux\nVERSION_ID=3.20.3\n":                           "Alpine Linux 3.20.3",
		"": "",
	}
	for data, want := range cases {
		if got := osReleaseName(data); got != want {
			t.Errorf("osReleaseName(%q) = %q, want %q", data, got, want)
		}
	}
}
