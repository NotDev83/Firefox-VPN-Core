package routing

import (
	"context"
	"testing"
)

// The WARP rules send names and addresses through WARP; Direct and Block
// win over them, and what no rule names goes through the proxy.
func TestWarpRules(t *testing.T) {
	r, err := New(Config{
		Dir:    t.TempDir(),
		Direct: []string{"domain:web.chat.example"},
		Block:  []string{"domain:ads.chat.example"},
		Warp:   []string{"domain:chat.example", "domain:chat.test", "198.51.100.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]Action{
		"chat.example":     Warp,
		"cdn.chat.example": Warp,
		"198.51.100.7":     Warp,
		"web.chat.example": Direct,
		"ads.chat.example": Block,
		"example.com":      Proxy,
	} {
		if got := r.Decide(context.Background(), host, nil); got != want {
			t.Errorf("%s: %s, want %s", host, got, want)
		}
	}
	if Warp.String() != "warp" {
		t.Fatal(Warp.String())
	}
}
