//go:build (!windows && !linux) || android

package netstate

func connected() bool { return true }

func current() (string, bool) { return "", false }
