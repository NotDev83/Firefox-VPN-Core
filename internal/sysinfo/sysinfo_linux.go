//go:build linux && !android

package sysinfo

import (
	"os"

	"golang.org/x/sys/unix"
)

func describe() string {
	name := "Linux"
	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if data, err := os.ReadFile(path); err == nil {
			if n := osReleaseName(string(data)); n != "" {
				name = n
				break
			}
		}
	}
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		if kernel := unix.ByteSliceToString(u.Release[:]); kernel != "" {
			name += " (kernel " + kernel + ")"
		}
	}
	return name
}
