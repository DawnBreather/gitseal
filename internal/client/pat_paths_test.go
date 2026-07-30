package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withNoRealGlab makes the glab probe deterministic in tests by emptying PATH, so a
// developer's own live token can never leak into an assertion about paths.
func withNoRealGlab(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", "")
	for _, v := range patEnvVars {
		t.Setenv(v, "")
	}
	t.Setenv("GLAB_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
}

// TestResolvePATMacOSApplicationSupport is the incident. glab on macOS writes to
// ~/Library/Application Support/glab-cli/config.yml; the old candidate list probed
// only $XDG_CONFIG_HOME and ~/.config, so an authenticated developer on a Mac was
// told "no GitLab token found" with the token sitting on disk.
//
// This test FAILS against the pre-fix pat.go.
func TestResolvePATMacOSApplicationSupport(t *testing.T) {
	withNoRealGlab(t)
	home := t.TempDir()
	t.Setenv("HOME", home)

	dir := filepath.Join(home, "Library", "Application Support", "glab-cli")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeGlabConfig(t, filepath.Join(dir, "config.yml"), "gitlab.example.com", "glpat-mac")

	// XDG_CONFIG_HOME stays UNSET on purpose — that is the incident's configuration.
	// An earlier version of this test pointed XDG at Application Support to make the
	// candidate resolve on Linux too, and in doing so it hid the fact that the fix did
	// not probe the macOS path unless XDG happened to name it. Calibration caught that.
	got, src, err := ResolvePAT("gitlab.example.com", "")
	if err != nil {
		t.Fatalf("token is on disk but was not found: %v", err)
	}
	if got != "glpat-mac" || src != "glab-config" {
		t.Fatalf("got (%q, %q), want (glpat-mac, glab-config)", got, src)
	}
}

// TestResolvePATLegacyBeatsXDG pins glab's OWN precedence. glab prefers the legacy
// ~/.config location; the old code preferred $XDG_CONFIG_HOME. On a box where both
// exist, sealdctl and glab therefore read DIFFERENT files, which surfaces as a stale
// token and an opaque broker 401 instead of a clean failure.
func TestResolvePATLegacyBeatsXDG(t *testing.T) {
	withNoRealGlab(t)
	home := t.TempDir()
	t.Setenv("HOME", home)

	legacy := filepath.Join(home, ".config", "glab-cli")
	xdg := filepath.Join(home, "xdg")
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(xdg, "glab-cli"), 0700); err != nil {
		t.Fatal(err)
	}
	writeGlabConfig(t, filepath.Join(legacy, "config.yml"), "gitlab.example.com", "glpat-legacy")
	writeGlabConfig(t, filepath.Join(xdg, "glab-cli", "config.yml"), "gitlab.example.com", "glpat-xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)

	got, _, err := ResolvePAT("gitlab.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if got != "glpat-legacy" {
		t.Fatalf("got %q, want glpat-legacy — sealdctl must read the same file glab reads", got)
	}
}

// TestResolvePATIsHostExact pins the reason `glab config get token` is the LAST probe
// rather than the second: a config with a top-level `token:` answers that global
// token for hosts it knows nothing about. The YAML read must ignore the top-level key.
func TestResolvePATIsHostExact(t *testing.T) {
	withNoRealGlab(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yml")
	os.WriteFile(cfg, []byte(`token: GLOBAL-WRONG-TOKEN
hosts:
  gitlab.example.com:
    token: glpat-right
`), 0600)

	got, _, err := ResolvePAT("gitlab.example.com", cfg)
	if err != nil || got != "glpat-right" {
		t.Fatalf("got (%q, %v), want glpat-right", got, err)
	}

	// A host with no entry must NOT inherit the top-level token.
	if _, _, err := ResolvePAT("other.example.com", cfg); err == nil {
		t.Fatal("a host with no entry must not inherit the top-level token")
	}
}

// TestPATNotFoundErrorEnumeratesProbes pins the diagnosis. The old message named one
// remedy — `glab auth login` — which the developer in the incident had already run
// successfully, and it hid every path it had searched.
func TestPATNotFoundErrorEnumeratesProbes(t *testing.T) {
	withNoRealGlab(t)
	home := t.TempDir()
	t.Setenv("HOME", home)

	_, _, probes, err := ResolvePATVerbose("gitlab.example.com", "")
	if err == nil {
		t.Fatal("expected failure with no token anywhere")
	}
	if len(probes) < 4 {
		t.Fatalf("want a probe per location, got %d: %+v", len(probes), probes)
	}
	msg := err.Error()
	for _, want := range []string{"$GITLAB_TOKEN", "glab-cli", "gitlab.example.com"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message must name %q; got:\n%s", want, msg)
		}
	}
	var nf *PATNotFoundError
	if !asPATNotFound(err, &nf) {
		t.Fatalf("want *PATNotFoundError, got %T", err)
	}
}

// TestProbesNeverContainTokens pins the hygiene invariant: the ledger is rendered
// into errors and into `doctor`, both of which get pasted into chat windows.
func TestProbesNeverContainTokens(t *testing.T) {
	withNoRealGlab(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".config", "glab-cli")
	os.MkdirAll(dir, 0700)
	const secret = "glpat-SUPER-SECRET-VALUE"
	writeGlabConfig(t, filepath.Join(dir, "config.yml"), "gitlab.example.com", secret)

	tok, _, probes, err := ResolvePATVerbose("gitlab.example.com", "")
	if err != nil || tok != secret {
		t.Fatalf("setup: got (%q, %v)", tok, err)
	}
	for _, p := range probes {
		if strings.Contains(p.What, secret) || strings.Contains(p.Outcome, secret) {
			t.Fatalf("probe leaks the token: %+v", p)
		}
	}
}

// TestLooksLikeToken pins the guard that keeps help text out of an auth header.
// `glab auth token` with no flag exits 0 and prints 742 bytes of help to stdout, so
// "exit status 0 and non-empty output" is not a usable success predicate.
func TestLooksLikeToken(t *testing.T) {
	for _, bad := range []string{
		"",
		"short",
		"Manage glab's authentication state.\n\n  USAGE\n    glab auth <command>",
		"glpat-abc def",
		"A new version of glab has been released\nglpat-abc",
	} {
		if looksLikeToken(bad) {
			t.Errorf("must reject %q", firstLine(bad))
		}
	}
	// Synthetic, and deliberately so: an earlier draft of this test pasted a REAL token
	// copied out of `glab auth status --show-token` output, and GitHub push protection
	// caught it on the way out. Token-shaped fixtures must be constructed, never lifted
	// from a live tool's output — the whole point of the function is that it accepts
	// anything token-shaped, so the shape is all a fixture needs.
	if !looksLikeToken("glpat-0000000000000000000x") {
		t.Error("must accept a real token shape")
	}
}

// TestScrubbedEnvDropsTokenVars pins the verified bleed: an unscrubbed child makes
// `glab config get token --host <unknown>` echo $GITLAB_TOKEN back at exit 0, so the
// env probe is laundered into a "glab" source and the reported origin is wrong.
func TestScrubbedEnvDropsTokenVars(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "decoy")
	t.Setenv("GITLAB_ACCESS_TOKEN", "decoy")
	t.Setenv("OAUTH_TOKEN", "decoy")
	t.Setenv("GITLAB_HOST", "decoy.example.com")
	for _, kv := range scrubbedEnv() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "GITLAB_TOKEN", "GITLAB_ACCESS_TOKEN", "OAUTH_TOKEN", "GITLAB_HOST":
			t.Errorf("%s must not reach the glab child process", k)
		}
	}
}

func writeGlabConfig(t *testing.T, path, host, token string) {
	t.Helper()
	body := "hosts:\n  " + host + ":\n    token: " + token + "\n    api_protocol: https\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

func asPATNotFound(err error, out **PATNotFoundError) bool {
	e, ok := err.(*PATNotFoundError)
	if ok {
		*out = e
	}
	return ok
}
