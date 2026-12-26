package logx

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestErrStripsURLSecrets(t *testing.T) {
	Verbose.Store(false)
	t.Cleanup(func() { Verbose.Store(false) })

	// A relay transport error embeds the full request URL, secret query
	// and all; a non-verbose log must not carry it.
	urlErr := &url.Error{
		Op:  "Get",
		URL: "https://relay.example/worker?secret=CANARY&url=https://vpn.mozilla.org/",
		Err: errors.New("connection refused"),
	}
	for _, err := range []error{urlErr, fmt.Errorf("sign-in: %w", urlErr)} {
		got := Err(err)
		if strings.Contains(got, "CANARY") {
			t.Fatalf("Err must not leak the relay secret, got %q", got)
		}
		if !strings.Contains(got, "relay.example/worker") {
			t.Fatalf("Err should keep scheme/host/path for diagnosis, got %q", got)
		}
	}

	// Userinfo passwords go too.
	withUserinfo := &url.Error{
		Op:  "Get",
		URL: "https://user:hunter2@relay.example/",
		Err: errors.New("dial failed"),
	}
	if got := Err(withUserinfo); strings.Contains(got, "hunter2") || strings.Contains(got, "user@") {
		t.Fatalf("Err must not leak URL userinfo, got %q", got)
	}

	// An error type with its own Redacted keeps using it.
	if got := Err(errRedactedForTest{}); got != "redacted text" {
		t.Fatalf("Err must prefer Redacted(), got %q", got)
	}

	// Verbose (detailed logs) is the user's explicit choice: verbatim.
	Verbose.Store(true)
	if got := Err(urlErr); !strings.Contains(got, "CANARY") {
		t.Fatalf("a verbose log shows the full error, got %q", got)
	}
}

type errRedactedForTest struct{}

func (errRedactedForTest) Error() string    { return "full text with CANARY" }
func (errRedactedForTest) Redacted() string { return "redacted text" }
