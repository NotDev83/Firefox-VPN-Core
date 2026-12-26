package accounts

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/fxa"
)

// The manager's saves keep the device record that another writer stored
// after the manager loaded its copy; erasing it made every start register
// a new "Firefox's built-in VPN" entry in the account's connected services.
func TestManagerKeepsDeviceRecord(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	acc, _, err := store.Add("a@example.com", &fxa.SavedTokens{AccessToken: "access", RefreshToken: "refresh"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(store, []string{acc.ID}, Policy{ThresholdPercent: 90}, filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}

	stored, _ := store.Get(acc.ID)
	stored.DeviceID, stored.DeviceToken = "dev-1", "fingerprint"
	if err := store.Save(stored); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.ObserveUsage(acc.ID, Usage{LimitBytes: 100, RemainingBytes: 90}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.MarkUnavailable(acc.ID, Why{Code: ReasonNotEntitled, Text: "test", Detail: "timeout"}, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// The reason's code and detail are kept for the apps, next to the text.
	if marked, _ := store.Get(acc.ID); marked.Reason != "test" || marked.ReasonCode != ReasonNotEntitled || marked.ReasonDetail != "timeout" {
		t.Fatalf("reason kept: %+v", marked)
	}
	if err := mgr.Activate(acc.ID); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.DeviceID != "dev-1" || got.DeviceToken != "fingerprint" {
		t.Fatalf("device record lost: %+v", got)
	}
	if got.Reason != "" || got.ReasonCode != "" || got.ReasonDetail != "" {
		t.Fatalf("a usable account has no reason: %+v", got)
	}
	if got.Usage == nil || got.Usage.RemainingBytes != 90 || got.Status != StatusReady {
		t.Fatalf("manager fields not saved: %+v", got)
	}
}

func TestStoredAutomaticRetryRequiresManualSignIn(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	acc, _, err := store.Add("a@example.com", &fxa.SavedTokens{AccessToken: "access", RefreshToken: "refresh"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	acc.Status, acc.ReasonCode, acc.RetryAt = StatusUnavailable, ReasonSignInRetry, time.Now().Add(time.Hour)
	if err := store.Save(acc); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(acc.ID)
	if err != nil || got.Status != StatusReauthRequired || got.ReasonCode != ReasonSignInRequired || !got.RetryAt.IsZero() {
		t.Fatalf("expected a manual sign-in, got %s (%s), retry at %v, error %v", got.Status, got.ReasonCode, got.RetryAt, err)
	}
}

// The renewal loop re-reads the same quota every few minutes; an
// unchanged reading must not rewrite the account file (fsynced) each
// cycle. The stored check time still refreshes hourly, and a real
// change always writes.
func TestSaveStateSkipsUnchangedUsage(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	acc, _, err := store.Add("a@example.com", &fxa.SavedTokens{AccessToken: "access", RefreshToken: "refresh"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	checked := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local)
	usage := Usage{LimitBytes: 100, RemainingBytes: 90, CheckedAt: checked}
	acc.Usage = &usage
	if err := store.SaveState(acc); err != nil {
		t.Fatal(err)
	}

	// Same quota, checked 8 minutes later: no rewrite.
	again := acc
	again.Usage = &Usage{LimitBytes: 100, RemainingBytes: 90, CheckedAt: checked.Add(8 * time.Minute)}
	if err := store.SaveState(again); err != nil {
		t.Fatal(err)
	}
	got, _ := store.Get(acc.ID)
	if got.Usage == nil || !got.Usage.CheckedAt.Equal(checked) {
		t.Fatalf("unchanged usage was rewritten: %+v", got.Usage)
	}

	// Two hours later the stored check time refreshes.
	again.Usage = &Usage{LimitBytes: 100, RemainingBytes: 90, CheckedAt: checked.Add(2 * time.Hour)}
	if err := store.SaveState(again); err != nil {
		t.Fatal(err)
	}
	got, _ = store.Get(acc.ID)
	if got.Usage == nil || !got.Usage.CheckedAt.Equal(checked.Add(2*time.Hour)) {
		t.Fatalf("a stale check time was not refreshed: %+v", got.Usage)
	}

	// A changed reading always writes.
	again.Usage = &Usage{LimitBytes: 100, RemainingBytes: 80, CheckedAt: checked.Add(2*time.Hour + time.Minute)}
	if err := store.SaveState(again); err != nil {
		t.Fatal(err)
	}
	got, _ = store.Get(acc.ID)
	if got.Usage == nil || got.Usage.RemainingBytes != 80 {
		t.Fatalf("a changed usage was not saved: %+v", got.Usage)
	}
}
