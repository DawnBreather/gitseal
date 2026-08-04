package broker

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// versionReq drives HandleUnseal with an optional X-Seald-Client-Version header
// (empty = header omitted). It stops at the version gate: no GitLab token, so a
// request that PASSES the gate then fails auth (not 426). We only assert whether
// the response is the 426 upgrade-required from the gate.
func versionReq(t *testing.T, b *Broker, clientVer string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"project_id": int64(412),
		"ciphertext": base64.StdEncoding.EncodeToString([]byte("x")),
		"name":       "K",
	})
	r := httptest.NewRequest("POST", "/v1/unseal", strings.NewReader(string(body)))
	if clientVer != "" {
		r.Header.Set("X-Seald-Client-Version", clientVer)
	}
	w := httptest.NewRecorder()
	b.HandleUnseal(w, r)
	return w
}

func is426(w *httptest.ResponseRecorder) bool { return w.Code == http.StatusUpgradeRequired }

// The gate is a deliberate, centralized, reversible switch. With no floor
// configured it must be completely dormant — never 426 regardless of the header.
func TestVersionGate_FloorUnset_NeverBlocks(t *testing.T) {
	b, _ := testBroker(t, "http://unused", 412) // MinClientVersion == ""
	for _, v := range []string{"", "v0.0.1", "v9.9.9", "dev"} {
		if is426(versionReq(t, b, v)) {
			t.Errorf("floor unset: client %q must not be blocked", v)
		}
	}
}

// With a floor set, a client OLDER than the floor is refused 426 (Upgrade
// Required) — this is the whole point of the gate.
func TestVersionGate_OldClient_Blocked(t *testing.T) {
	b, _ := testBroker(t, "http://unused", 412)
	b.MinClientVersion = "v0.1.4"
	w := versionReq(t, b, "v0.1.3")
	if !is426(w) {
		t.Fatalf("old client (v0.1.3 < floor v0.1.4) must get 426, got %d", w.Code)
	}
	// the message should name the floor so a human knows what to do
	if body := w.Body.String(); !strings.Contains(body, "v0.1.4") {
		t.Errorf("426 body should name the required floor v0.1.4, got %q", body)
	}
}

// A client AT or ABOVE the floor passes the gate (it will then fail auth here,
// which is NOT 426 — that is the signal the gate let it through).
func TestVersionGate_CurrentClient_PassesGate(t *testing.T) {
	b, _ := testBroker(t, "http://unused", 412)
	b.MinClientVersion = "v0.1.4"
	for _, v := range []string{"v0.1.4", "v0.1.5", "v1.0.0"} {
		if is426(versionReq(t, b, v)) {
			t.Errorf("client %q >= floor v0.1.4 must pass the gate (not 426)", v)
		}
	}
}

// ROLLOUT SAFETY: a client that predates this feature sends NO version header.
// Turning the floor on must NOT lock those out — a missing header is allowed
// (logged), so enabling the gate is not a hard cutover.
func TestVersionGate_MissingHeader_Allowed(t *testing.T) {
	b, _ := testBroker(t, "http://unused", 412)
	b.MinClientVersion = "v0.1.4"
	if is426(versionReq(t, b, "")) {
		t.Fatal("a client with no version header (predates the feature) must not be 426'd")
	}
}

// A dev / unparseable client version must never be locked out (fail open) — a
// locally-built binary is not a stale release.
func TestVersionGate_DevClient_Allowed(t *testing.T) {
	b, _ := testBroker(t, "http://unused", 412)
	b.MinClientVersion = "v0.1.4"
	for _, v := range []string{"dev", "garbage", "v0.1"} {
		if is426(versionReq(t, b, v)) {
			t.Errorf("unparseable client version %q must fail open (not 426)", v)
		}
	}
}
