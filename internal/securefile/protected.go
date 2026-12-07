package securefile

import (
	"fmt"
	"os"
)

// ReadProtected reads a secret file, decrypting it on Windows. Legacy
// plaintext files are encrypted in place on their first successful read.
func ReadProtected(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	plain, protected, err := unprotectData(data)
	if err != nil {
		return nil, fmt.Errorf("decrypting private file: %w", err)
	}
	if !protected {
		encrypted, err := protectData(plain)
		if err != nil {
			return nil, fmt.Errorf("protecting legacy private file: %w", err)
		}
		if err := WritePrivate(path, encrypted); err != nil {
			return nil, fmt.Errorf("migrating private file to protected storage: %w", err)
		}
	}
	return plain, nil
}

// WriteProtected encrypts a secret file with the current Windows user's
// DPAPI key before writing it with the normal private-file safeguards.
func WriteProtected(path string, data []byte) error {
	encrypted, err := protectData(data)
	if err != nil {
		return fmt.Errorf("protecting private file: %w", err)
	}
	return WritePrivate(path, encrypted)
}
