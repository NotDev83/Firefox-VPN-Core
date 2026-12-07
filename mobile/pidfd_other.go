//go:build !android

package mobile

// checkPidfd matters on Android only (pidfd_android.go).
func checkPidfd() {}
