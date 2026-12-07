//go:build windows

package securefile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	secret := []byte(`{"refresh_token":"sensitive-refresh-token"}`)
	if err := WriteProtected(path, secret); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("sensitive-refresh-token")) {
		t.Fatal("credentials were written in plaintext")
	}
	got, err := ReadProtected(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("round trip mismatch: %q", got)
	}
}

func TestReadProtectedMigratesLegacyPlaintext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	secret := []byte(`{"refresh_token":"legacy-refresh-token"}`)
	if err := os.WriteFile(path, secret, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadProtected(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("migration read mismatch: %q", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("legacy-refresh-token")) {
		t.Fatal("legacy credentials were not encrypted in place")
	}
	if !bytes.HasPrefix(raw, []byte(dpapiPrefix)) {
		t.Fatal("legacy credentials do not have the DPAPI envelope")
	}
}
