//go:build !windows && !darwin && (!linux || android)

package sysinfo

// Android's app logs the device itself (CrashReport.noteDevice).
func describe() string { return "" }
