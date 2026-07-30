package client

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// fakeEnv is a counting AuthEnv: PATCalls is the assertion that carries the whole
// principle. "A command must not acquire a credential it might not use" is prose until
// it is `env.PATCalls == 0`.
type fakeEnv struct {
	keys      []ssh.Signer
	keysErr   error
	known     map[string]bool
	knownErr  error
	token     string
	tokenErr  error
	PATCalls  int
	AgentHits int
	fileKey   *SSHSigner
	fileErr   error
}

func (f *fakeEnv) env() AuthEnv {
	return AuthEnv{
		AgentKeys: func() ([]ssh.Signer, error) {
			f.AgentHits++
			return f.keys, f.keysErr
		},
		KeyFile: func(string) (*SSHSigner, error) { return f.fileKey, f.fileErr },
		PAT: func(host string) (string, string, []Probe, error) {
			f.PATCalls++
			if f.tokenErr != nil {
				return "", "", []Probe{{"$GITLAB_TOKEN", "not set"}}, f.tokenErr
			}
			return f.token, "env", []Probe{{"$GITLAB_TOKEN", "found"}}, nil
		},
		KnownFP: func(fp string) (bool, error) {
			if f.knownErr != nil {
				return false, f.knownErr
			}
			return f.known[fp], nil
		},
	}
}

func newKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fp(s ssh.Signer) string { return ssh.FingerprintSHA256(s.PublicKey()) }

// TestPrefersSSHAndNeverAsksForAToken IS the incident: a developer with a
// broker-registered agent key and no PAT anywhere. Before the fix she was refused by a
// PAT gate that ran before the SSH path was considered.
//
// env.PATCalls == 0 is the mechanised principle — not "the SSH path was chosen", but
// "the credential the command does not use was never even asked for".
func TestPrefersSSHAndNeverAsksForAToken(t *testing.T) {
	k := newKey(t)
	f := &fakeEnv{keys: []ssh.Signer{k}, known: map[string]bool{fp(k): true}, tokenErr: errors.New("no token")}

	a, err := ResolveUnsealAuth(AuthAuto, "gitlab.example.com", "", "http://broker", f.env())
	if err != nil {
		t.Fatalf("a registered agent key must be enough: %v", err)
	}
	if a.Mode != AuthSSH {
		t.Fatalf("Mode = %q, want ssh", a.Mode)
	}
	if a.Token != "" {
		t.Fatal("an SSH resolution must carry no token")
	}
	if f.PATCalls != 0 {
		t.Fatalf("PAT was resolved %d time(s); it must not be touched on the SSH path", f.PATCalls)
	}
}

// TestPicksTheKeyTheBrokerKnows pins the latent defect that would have replaced her
// token error with a 401: LoadSSHSigner returns the FIRST agent key, and she has four
// keys on her GitLab profile. Here only the SECOND is registered.
func TestPicksTheKeyTheBrokerKnows(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	f := &fakeEnv{keys: []ssh.Signer{k1, k2}, known: map[string]bool{fp(k2): true}}

	a, err := ResolveUnsealAuth(AuthAuto, "h", "", "http://broker", f.env())
	if err != nil {
		t.Fatal(err)
	}
	if a.Signer.Fingerprint() != fp(k2) {
		t.Fatalf("chose %s, want the broker-known key %s", a.Signer.Fingerprint(), fp(k2))
	}
}

// TestBrokerUnreachableKeepsSSH pins the asymmetry that is easiest to lose in review:
// a KnownFP TRANSPORT error is not "unregistered". If a broker blip demoted SSH, a
// developer would silently switch to a long-lived token — the opposite of what challenge auth is for.
func TestBrokerUnreachableKeepsSSH(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	f := &fakeEnv{keys: []ssh.Signer{k1, k2}, knownErr: errors.New("dial tcp: timeout"), token: "glpat-x"}

	a, err := ResolveUnsealAuth(AuthAuto, "h", "", "http://broker", f.env())
	if err != nil {
		t.Fatal(err)
	}
	if a.Mode != AuthSSH {
		t.Fatalf("Mode = %q; a broker blip must not demote to PAT", a.Mode)
	}
	if f.PATCalls != 0 {
		t.Fatalf("PAT resolved %d time(s) after a broker blip", f.PATCalls)
	}
	if len(a.Candidates) != 1 {
		t.Fatalf("want the remaining key as a candidate, got %d", len(a.Candidates))
	}
}

// TestAuthPATNeverDialsTheAgent is the mirror of the first test.
func TestAuthPATNeverDialsTheAgent(t *testing.T) {
	k := newKey(t)
	f := &fakeEnv{keys: []ssh.Signer{k}, known: map[string]bool{fp(k): true}, token: "glpat-x"}

	a, err := ResolveUnsealAuth(AuthPAT, "h", "", "http://broker", f.env())
	if err != nil {
		t.Fatal(err)
	}
	if a.Mode != AuthPAT || a.Token != "glpat-x" {
		t.Fatalf("got (%q, %q), want (pat, glpat-x)", a.Mode, a.Token)
	}
	if f.AgentHits != 0 {
		t.Fatalf("agent dialled %d time(s) under --auth=pat", f.AgentHits)
	}
	if !a.UsingFallbackPAT() {
		t.Error("an explicit --auth=pat is still a PAT resolution")
	}
}

// TestAuthSSHFailsWithoutResolvingAPAT: --auth=ssh was unreachable before the fix
// because it was parsed behind the gate. It must now fail on the SSH axis alone.
func TestAuthSSHFailsWithoutResolvingAPAT(t *testing.T) {
	f := &fakeEnv{token: "glpat-would-have-worked"}

	_, err := ResolveUnsealAuth(AuthSSH, "h", "", "http://broker", f.env())
	if err == nil {
		t.Fatal("expected failure: no agent, no key")
	}
	if f.PATCalls != 0 {
		t.Fatalf("--auth=ssh resolved a PAT %d time(s)", f.PATCalls)
	}
	if !strings.Contains(err.Error(), "ssh") {
		t.Errorf("message must be about SSH; got:\n%s", err)
	}
}

// TestNeitherTransportNamesBoth: the failure a developer with nothing sees must carry
// both ledgers. The message it replaces named one remedy and hid every probe.
func TestNeitherTransportNamesBoth(t *testing.T) {
	f := &fakeEnv{tokenErr: errors.New("no token")}

	_, err := ResolveUnsealAuth(AuthAuto, "gitlab.example.com", "", "http://broker", f.env())
	if err == nil {
		t.Fatal("expected failure")
	}
	msg := err.Error()
	for _, want := range []string{"SSH", "PAT", "ssh-agent", "$GITLAB_TOKEN", "ssh-add", "gitlab.example.com"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message must name %q; got:\n%s", want, msg)
		}
	}
}

// TestParseAuthMode: --auth=typo used to mean SSH-preferred, because the code tested
// `!= "pat"`.
func TestParseAuthMode(t *testing.T) {
	for in, want := range map[string]AuthMode{"": AuthAuto, "auto": AuthAuto, "ssh": AuthSSH, "pat": AuthPAT} {
		got, err := ParseAuthMode(in)
		if err != nil || got != want {
			t.Errorf("ParseAuthMode(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	if _, err := ParseAuthMode("sssh"); err == nil {
		t.Error("a typo must be an error, not a silent mode")
	}
}

// TestDiagnosisNeverLeaksCredentials: Report() is pasted into chat windows.
func TestDiagnosisNeverLeaksCredentials(t *testing.T) {
	const secret = "glpat-SECRET-DO-NOT-PRINT"
	k := newKey(t)
	f := &fakeEnv{keys: []ssh.Signer{k}, token: secret}

	a, err := ResolveUnsealAuth(AuthPAT, "h", "", "http://broker", f.env())
	if err != nil {
		t.Fatal(err)
	}
	if a.Token != secret {
		t.Fatalf("setup: token = %q", a.Token)
	}
	if strings.Contains(a.Diag.Report(), secret) {
		t.Fatal("Report() leaks the token")
	}
}
