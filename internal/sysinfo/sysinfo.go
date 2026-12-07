// Package sysinfo names the operating system the core runs on, for the log:
// a report then says which Windows, macOS, or Linux it came from. It holds
// nothing about the person or the machine's name.
package sysinfo

import (
	"bufio"
	"strings"
)

// OS names the system and its version, such as "Windows 11 24H2 (build
// 26100.2605, Professional)", "macOS 15.1", or "Ubuntu 24.04.1 LTS (kernel
// 6.8.0-49-generic)". Empty where it is not known, and on Android, whose
// app logs the device itself.
func OS() string {
	return describe()
}

// osReleaseName is the name in an /etc/os-release file: PRETTY_NAME, else
// NAME with VERSION_ID.
func osReleaseName(data string) string {
	values := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(data))
	for scanner.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(scanner.Text()), "=")
		if !ok || strings.HasPrefix(key, "#") {
			continue
		}
		values[key] = strings.Trim(value, `"'`)
	}
	if name := values["PRETTY_NAME"]; name != "" {
		return name
	}
	return strings.TrimSpace(values["NAME"] + " " + values["VERSION_ID"])
}
