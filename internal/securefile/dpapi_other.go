//go:build !windows

package securefile

// Non-Windows development builds retain the upstream private-file behavior.
func protectData(data []byte) ([]byte, error) { return append([]byte(nil), data...), nil }
func unprotectData(data []byte) ([]byte, bool, error) { return data, true, nil }
