package sysinfo

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func describe() string {
	v := windows.RtlGetVersion()
	if v == nil {
		return ""
	}
	var product, display, edition, kind string
	var revision uint64
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		product, _, _ = k.GetStringValue("ProductName")
		display, _, _ = k.GetStringValue("DisplayVersion")
		edition, _, _ = k.GetStringValue("EditionID")
		kind, _, _ = k.GetStringValue("InstallationType")
		revision, _, _ = k.GetIntegerValue("UBR")
		k.Close()
	}
	return windowsName(v.MajorVersion, v.MinorVersion, v.BuildNumber, revision, product, display, edition, kind)
}

// windowsName puts the version together. ProductName still says
// "Windows 10" on Windows 11, so the build number decides for a desktop;
// a server keeps its product name.
func windowsName(major, minor, build uint32, revision uint64, product, display, edition, kind string) string {
	name := fmt.Sprintf("Windows %d.%d", major, minor)
	switch {
	case strings.EqualFold(kind, "Server") && product != "":
		name = product
	case major == 10 && build >= 22000:
		name = "Windows 11"
	case major == 10:
		name = "Windows 10"
	case product != "":
		name = product
	}
	if display != "" && !strings.EqualFold(kind, "Server") {
		name += " " + display
	}
	details := fmt.Sprintf("build %d", build)
	if revision > 0 {
		details += fmt.Sprintf(".%d", revision)
	}
	if edition != "" {
		details += ", " + edition
	}
	return name + " (" + details + ")"
}
