package sysinfo

import "golang.org/x/sys/unix"

func describe() string {
	version, err := unix.Sysctl("kern.osproductversion")
	if err != nil || version == "" {
		return "macOS"
	}
	name := "macOS " + version
	if build, err := unix.Sysctl("kern.osversion"); err == nil && build != "" {
		name += " (" + build + ")"
	}
	// An Intel build running on Apple silicon.
	if translated, err := unix.SysctlUint32("sysctl.proc_translated"); err == nil && translated == 1 {
		name += " under Rosetta"
	}
	return name
}
