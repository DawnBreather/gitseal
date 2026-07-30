package client

import (
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Credential resolution for `unseal`, in ONE place.
//
// The defect this file exists to make impossible: `unseal` had two auth transports
// and no chooser. The command prologue resolved a PAT and exited on failure, and only
// ~80 lines later, inside emitUnsealed, did it decide it PREFERRED the transport that
// takes no token at all (UnsealSSH has no token parameter). Acquisition preceded
// selection, so a developer with an ssh-agent and no PAT was refused by the PAT gate
// before the SSH path was ever considered, and `--auth=ssh` died at the same gate
// because it was parsed behind it.
//
// The shape that forbids a recurrence: selection returns a VALUE that already carries
// the chosen credential and the record of how it was chosen. There is no way to ask
// this package "is there a PAT?" as a precondition, because resolution and selection
// are the same call, and the PAT branch runs only after SSH has been tried and failed.

// AuthMode is the --auth flag: which transport to use.
type AuthMode string

const (
	AuthAuto AuthMode = "auto" // SSH if a broker-known agent key exists, else PAT
	AuthSSH  AuthMode = "ssh"  // require SSH; never resolve a PAT
	AuthPAT  AuthMode = "pat"  // require a PAT; never touch the agent
)

// ParseAuthMode validates the flag. The old code tested `authMode != "pat"`, so
// `--auth=typo` silently meant SSH-preferred; a typo must be an error, not a mode.
func ParseAuthMode(s string) (AuthMode, error) {
	switch AuthMode(strings.TrimSpace(s)) {
	case "", AuthAuto:
		return AuthAuto, nil
	case AuthSSH:
		return AuthSSH, nil
	case AuthPAT:
		return AuthPAT, nil
	}
	return "", fmt.Errorf("--auth=%s is not a mode; use ssh, pat or auto", s)
}

// AuthDiagnosis is the ledger of everything tried, on both axes.
//
// It is a type of its own rather than a method on UnsealAuth so that the printing
// receiver is never the value that holds the credential: a stray %+v on a diagnosis
// cannot render a token or a private key.
type AuthDiagnosis struct {
	SSH []Probe
	PAT []Probe
}

// Report renders both ledgers for `doctor` and for the failure message.
func (d AuthDiagnosis) Report() string {
	var b strings.Builder
	b.WriteString("  SSH (preferred, no token needed)\n")
	writeProbes(&b, d.SSH)
	b.WriteString("  PAT (fallback)\n")
	writeProbes(&b, d.PAT)
	return b.String()
}

func writeProbes(b *strings.Builder, ps []Probe) {
	if len(ps) == 0 {
		b.WriteString("    (not attempted)\n")
		return
	}
	for _, p := range ps {
		mark := "✗"
		if p.Outcome == "found" || strings.HasPrefix(p.Outcome, "found") {
			mark = "✓"
		}
		fmt.Fprintf(b, "    %s %-46s %s\n", mark, p.What, p.Outcome)
	}
}

// NoCredentialError is the failure when neither transport is usable. It CARRIES the
// diagnosis rather than only formatting it, so `doctor` can render the ledger it
// actually collected instead of an empty one — the first version of doctor printed
// AuthDiagnosis{} beside this error and emitted a stray "(not attempted)" block.
type NoCredentialError struct {
	Host string
	Diag AuthDiagnosis
}

// Error names both axes, every path probed, and two remedies of which either one
// suffices — where the message it replaces named a single remedy that the developer in
// the incident had already performed successfully.
func (e *NoCredentialError) Error() string {
	return fmt.Sprintf("no way to authenticate to the broker for %s\n%s"+
		"Fix EITHER (one is sufficient):\n"+
		"  SSH:  ssh-add ~/.ssh/id_ed25519      — the key must already be on your GitLab\n"+
		"                                         profile; there is nothing else to onboard.\n"+
		"  PAT:  export GITLAB_TOKEN=glpat-…    or  glab auth login --hostname %s\n"+
		"Run `sealdctl doctor` for detail.", e.Host, e.Diag.Report(), e.Host)
}

// Err wraps the ledger into the failure a developer sees.
func (d AuthDiagnosis) Err(host string) error {
	return &NoCredentialError{Host: host, Diag: d}
}

// UnsealAuth is a RESOLVED credential: exactly one transport, already chosen.
type UnsealAuth struct {
	Mode   AuthMode // AuthSSH or AuthPAT — never AuthAuto after resolution
	Signer *SSHSigner
	Token  string
	Source string // "agent:SHA256:…" | "key:/path" | "env" | "glab" | "glab-config"
	Diag   AuthDiagnosis

	// Candidates are the remaining agent keys, kept only for the case where the broker
	// could not be asked which key it knows. Empty when the broker answered.
	Candidates []*SSHSigner
}

// UsingFallbackPAT reports a PAT chosen under AuthAuto — worth one line of advice,
// since a long-lived token on a laptop is what SSH challenge auth exists to
// avoid. It is not an error: a container without agent forwarding has only this path.
func (a *UnsealAuth) UsingFallbackPAT() bool { return a.Mode == AuthPAT && a.Source != "" }

// AuthEnv is the injection seam. Every external dependency of resolution — the agent,
// glab, the filesystem, the broker — arrives as a function, so the CLI's auth
// SELECTION is unit-testable with no agent, no network and no fixtures. Its absence
// is precisely why a defect that made the SSH path unreachable shipped alongside a
// passing SSH end-to-end suite: there was nothing to inject into, because the decision
// lived in statement order inside a 100-line function.
type AuthEnv struct {
	AgentKeys func() ([]ssh.Signer, error)
	KeyFile   func(path string) (*SSHSigner, error)
	PAT       func(host string) (token, source string, probes []Probe, err error)
	KnownFP   func(fingerprint string) (bool, error)
}

// RealAuthEnv wires AuthEnv to the real agent, glab and broker.
func RealAuthEnv(brokerURL string) AuthEnv {
	r := &RemoteSignerResolver{BrokerURL: brokerURL}
	return AuthEnv{
		AgentKeys: AgentSigners,
		KeyFile:   func(p string) (*SSHSigner, error) { return LoadSSHSigner(p, "") },
		PAT: func(host string) (string, string, []Probe, error) {
			return ResolvePATVerbose(host, "") // "" = probe the candidate list, not one path
		},
		KnownFP: r.Registered,
	}
}

// ResolveUnsealAuth picks the transport and acquires only that transport's credential.
//
// Under AuthAuto the order is: agent keys the broker recognises, then an explicit
// --key/$SEALD_SSH_KEY file, then a PAT. Under AuthSSH the PAT function is never
// called; under AuthPAT the agent is never dialled.
func ResolveUnsealAuth(mode AuthMode, host, keyPath, brokerURL string, e AuthEnv) (*UnsealAuth, error) {
	var diag AuthDiagnosis

	if mode != AuthPAT {
		signer, candidates, probes := resolveSigner(keyPath, e)
		diag.SSH = probes
		if signer != nil {
			return &UnsealAuth{
				Mode: AuthSSH, Signer: signer, Source: "agent:" + signer.Fingerprint(),
				Candidates: candidates, Diag: diag,
			}, nil
		}
		if mode == AuthSSH {
			return nil, fmt.Errorf("--auth=ssh: no usable SSH signer\n%s"+
				"  start an agent and add the key that is on your GitLab profile:\n"+
				"    ssh-add ~/.ssh/id_ed25519", diag.Report())
		}
	} else {
		diag.SSH = []Probe{{"ssh-agent", "skipped (--auth=pat)"}}
	}

	token, source, probes, err := e.PAT(host)
	diag.PAT = probes
	if err == nil && token != "" {
		return &UnsealAuth{Mode: AuthPAT, Token: token, Source: source, Diag: diag}, nil
	}
	return nil, diag.Err(host)
}

// resolveSigner enumerates agent keys and picks the first the BROKER already knows.
//
// Selecting the first agent key blindly (what LoadSSHSigner does when no fingerprint
// is requested) is wrong for authentication: a developer with several keys loaded gets
// whichever is first, and the broker answers 401 for a key unrelated to gitseal — a
// failure that reads as an authorisation problem rather than a key-selection one.
//
// A KnownFP TRANSPORT error must not demote SSH. If the broker cannot be reached to
// say which key it knows, every agent key is kept as a candidate and the unseal
// attempt decides; treating "no answer" as "not registered" would let a broker blip
// silently switch the developer onto a long-lived token.
func resolveSigner(keyPath string, e AuthEnv) (*SSHSigner, []*SSHSigner, []Probe) {
	var probes []Probe

	keys, err := e.AgentKeys()
	switch {
	case err != nil:
		probes = append(probes, Probe{"ssh-agent", "unusable: " + err.Error()})
	case len(keys) == 0:
		probes = append(probes, Probe{"ssh-agent", "no keys loaded (SSH_AUTH_SOCK unset?)"})
	default:
		var all []*SSHSigner
		var unreachable bool
		for _, k := range keys {
			s := NewSSHSignerFrom(k)
			all = append(all, s)
			fp := s.Fingerprint()
			if e.KnownFP == nil {
				continue
			}
			known, kerr := e.KnownFP(fp)
			switch {
			case kerr != nil:
				unreachable = true
			case known:
				probes = append(probes, Probe{"ssh-agent key " + fp, "found (broker knows this key)"})
				return s, nil, probes
			default:
				probes = append(probes, Probe{"ssh-agent key " + fp, "not registered with the broker"})
			}
		}
		if unreachable || e.KnownFP == nil {
			probes = append(probes, Probe{"ssh-agent", fmt.Sprintf("broker unreachable; trying %d agent key(s)", len(all))})
			return all[0], all[1:], probes
		}
	}

	if keyPath != "" {
		s, err := e.KeyFile(keyPath)
		if err != nil {
			probes = append(probes, Probe{"key " + keyPath, err.Error()})
		} else {
			probes = append(probes, Probe{"key " + keyPath, "found"})
			return s, nil, probes
		}
	} else {
		probes = append(probes, Probe{"$SEALD_SSH_KEY / --key", "not set"})
	}
	return nil, nil, probes
}
