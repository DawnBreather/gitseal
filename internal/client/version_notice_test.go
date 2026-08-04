package client

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func versionSnapServer(t *testing.T, latest, min string) *httptest.Server {
	t.Helper()
	body := `{"projects":{}`
	if latest != "" {
		body += `,"latest_client_version":"` + latest + `"`
	}
	if min != "" {
		body += `,"min_client_version":"` + min + `"`
	}
	body += `}`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
}

// FetchClientVersions returns the broker-advertised (latest, min) client versions
// from the public snapshot. Both empty when the broker does not advertise them
// (feature dormant) — never an error for that case.
func TestFetchClientVersions(t *testing.T) {
	srv := versionSnapServer(t, "v0.1.4", "v0.1.2")
	defer srv.Close()
	latest, min, err := FetchClientVersions(srv.URL, filepath.Join(t.TempDir(), "c.json"))
	if err != nil {
		t.Fatalf("FetchClientVersions: %v", err)
	}
	if latest != "v0.1.4" || min != "v0.1.2" {
		t.Fatalf("got latest=%q min=%q, want v0.1.4 / v0.1.2", latest, min)
	}
}

func TestFetchClientVersions_Dormant(t *testing.T) {
	srv := versionSnapServer(t, "", "")
	defer srv.Close()
	latest, min, err := FetchClientVersions(srv.URL, filepath.Join(t.TempDir(), "c.json"))
	if err != nil {
		t.Fatalf("FetchClientVersions (dormant): %v", err)
	}
	if latest != "" || min != "" {
		t.Fatalf("dormant broker must advertise nothing, got latest=%q min=%q", latest, min)
	}
}

// UpdateNotice renders the L1 nudge. It returns "" (nothing to say) unless the
// running version is strictly older than latest AND both are parseable — so a dev
// build, an equal/newer version, or an un-advertised latest is silent.
func TestUpdateNotice(t *testing.T) {
	// older → a notice naming both versions
	n := UpdateNotice("v0.1.3", "v0.1.4")
	if n == "" || !strings.Contains(n, "v0.1.3") || !strings.Contains(n, "v0.1.4") {
		t.Fatalf("older: want a notice naming both versions, got %q", n)
	}
	// equal / newer / dev / no-latest → silent
	for _, p := range [][2]string{
		{"v0.1.4", "v0.1.4"},
		{"v0.1.5", "v0.1.4"},
		{"dev", "v0.1.4"},
		{"v0.1.3", ""},
		{"v0.1.3", "garbage"},
	} {
		if got := UpdateNotice(p[0], p[1]); got != "" {
			t.Errorf("UpdateNotice(%q,%q) = %q, want silent", p[0], p[1], got)
		}
	}
}
