// Package client implements the sealdctl laptop-side logic: resolving the
// developer's existing GitLab PAT, sealing offline, and calling the broker.
package client

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Probe records one attempt to find a credential: what was tried, and how it went.
// It NEVER holds a token value. Probes are rendered into user-facing errors and into
// `sealdctl doctor`, both of which must be safe to paste into a chat window.
type Probe struct {
	What    string // "$GITLAB_TOKEN" | "/Users/x/.config/glab-cli/config.yml" | "glab config get token"
	Outcome string // "not set" | "no such file" | "no token for this host" | "found"
}

// PATNotFoundError enumerates every probe that was attempted. The old error named
// one remedy ("run `glab auth login`") and hid the paths it had searched — which is
// how a developer who had ALREADY run `glab auth login` successfully was told to run
// it again. An error assembled from the probe ledger cannot name an attempt that did
// not happen, and cannot omit one that did.
type PATNotFoundError struct {
	Host   string
	Probes []Probe
}

func (e *PATNotFoundError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "no GitLab token found for %s; tried:", e.Host)
	for _, p := range e.Probes {
		fmt.Fprintf(&b, "\n    %-52s %s", p.What, p.Outcome)
	}
	b.WriteString("\n  set $GITLAB_TOKEN, or run `glab auth login --hostname " + e.Host + "`")
	return b.String()
}

// patEnvVars are the environment variables consulted, in order. glab itself honours
// all three, so a developer who exported any of them expects sealdctl to see it.
var patEnvVars = []string{"GITLAB_TOKEN", "GITLAB_ACCESS_TOKEN", "OAUTH_TOKEN"}

// ResolvePAT returns the developer's GitLab PAT for host. Signature preserved: the
// two best-effort callers (`env list`, `seal --from`'s advisory level check) and the
// existing tests compile unchanged. See ResolvePATVerbose for the probe ledger.
func ResolvePAT(host, configPath string) (token, source string, err error) {
	token, source, _, err = ResolvePATVerbose(host, configPath)
	return token, source, err
}

// ResolvePATVerbose resolves a PAT and returns the ledger of everything it tried.
//
// Order, and why it is this order:
//
//  1. $GITLAB_TOKEN / $GITLAB_ACCESS_TOKEN / $OAUTH_TOKEN.
//  2. The glab config file, read HOST-EXACTLY (hosts.<host>.token), across four
//     candidate locations — see glabConfigCandidates.
//  3. `glab config get token --host <host>`, LAST.
//
// Step 3 is last, not second, and that ordering is load-bearing: when the config
// carries a top-level `token:` key, `glab config get token --host <anything>`
// returns that GLOBAL token for hosts it knows nothing about (reproduced: a config
// with top-level `token: GLOBAL` answers GLOBAL for gitlab.com and for
// unknown.example.com alike). The YAML read in step 2 reads hosts.<host>.token and
// ignores the top-level key, so it is host-exact by construction. Step 3 is kept
// only because it is the one probe that can see a token glab stored in the OS
// keychain (use_keyring: true), where no file holds a token at any path.
//
// When configPath is non-empty it is honoured exactly and steps 2's other candidates
// and step 3 are skipped — an explicit path is an instruction, not a hint.
func ResolvePATVerbose(host, configPath string) (token, source string, probes []Probe, err error) {
	for _, name := range patEnvVars {
		if t := strings.TrimSpace(os.Getenv(name)); t != "" {
			return t, "env", append(probes, Probe{"$" + name, "found"}), nil
		}
		probes = append(probes, Probe{"$" + name, "not set"})
	}

	explicit := configPath != ""
	candidates := []glabConfigCandidate{{what: configPath, path: configPath}}
	if !explicit {
		candidates = glabConfigCandidates()
	}
	for _, c := range candidates {
		if c.path == "" {
			probes = append(probes, Probe{c.what, c.skip})
			continue
		}
		t, outcome := tokenFromGlabConfig(c.path, host)
		probes = append(probes, Probe{c.what, outcome})
		if t != "" {
			return t, "glab-config", probes, nil
		}
	}

	if !explicit {
		t, outcome := tokenFromGlab(host)
		probes = append(probes, Probe{"glab config get token --host " + host, outcome})
		if t != "" {
			return t, "glab", probes, nil
		}
	}

	return "", "", probes, &PATNotFoundError{Host: host, Probes: probes}
}

type glabConfigCandidate struct {
	what string // label for the ledger: the absolute path, or the unset variable
	path string // "" → not probeable; skip explains why
	skip string
}

// glabConfigCandidates lists where glab may keep config.yml, in GLAB's OWN
// precedence order.
//
// Two independent bugs are fixed by this list. First, the macOS location was never
// probed at all: glab resolves its directory through xdg.ConfigHome, which on darwin
// is ~/Library/Application Support — the exact path printed by `glab auth login` in
// the incident report, while sealdctl looked only under ~/.config. Second, the old
// code preferred $XDG_CONFIG_HOME over the legacy ~/.config path while glab prefers
// the reverse, so on a box where both exist sealdctl and glab read DIFFERENT files:
// that yields a stale token and an opaque broker 401 rather than a clean "not found".
//
// os.UserConfigDir() is used instead of a third hardcoded path — it returns
// ~/Library/Application Support on darwin and honours XDG on Linux, so a future
// platform is covered without another branch here.
func glabConfigCandidates() []glabConfigCandidate {
	var out []glabConfigCandidate
	seen := map[string]bool{}
	add := func(what, path, skip string) {
		if path == "" {
			out = append(out, glabConfigCandidate{what: what, skip: skip})
			return
		}
		p := filepath.Join(path, "glab-cli", "config.yml")
		if what == "" {
			what = p
		}
		if seen[p] {
			return
		}
		seen[p] = true
		out = append(out, glabConfigCandidate{what: p, path: p})
	}

	if d := os.Getenv("GLAB_CONFIG_DIR"); d != "" {
		p := filepath.Join(d, "config.yml") // GLAB_CONFIG_DIR already IS the glab dir
		if !seen[p] {
			seen[p] = true
			out = append(out, glabConfigCandidate{what: p, path: p})
		}
	} else {
		out = append(out, glabConfigCandidate{what: "$GLAB_CONFIG_DIR/config.yml", skip: "$GLAB_CONFIG_DIR unset"})
	}
	home := os.Getenv("HOME")
	if home != "" {
		add("", filepath.Join(home, ".config"), "") // glab's legacy location, which glab prefers
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		add("", x, "")
	} else {
		out = append(out, glabConfigCandidate{what: "$XDG_CONFIG_HOME/glab-cli/config.yml", skip: "$XDG_CONFIG_HOME unset"})
	}
	// os.UserConfigDir() covers the platform default: ~/Library/Application Support on
	// darwin, $XDG_CONFIG_HOME (else ~/.config) on Linux.
	if d, err := os.UserConfigDir(); err == nil {
		add("", d, "")
	}
	// …and the macOS location UNCONDITIONALLY, because os.UserConfigDir() only reports
	// it when GOOS=darwin. A calibration test caught this: a Mac layout with
	// XDG_CONFIG_HOME unset still missed the very path from the incident report, and my
	// first test masked the hole by setting XDG itself. Probing a path that does not
	// exist costs one stat and keeps the list honest on every platform.
	if home != "" {
		add("", filepath.Join(home, "Library", "Application Support"), "")
	}
	return out
}

// tokenFromGlabConfig reads hosts.<host>.token — host-exact, ignoring any top-level
// `token:` key. Returns ("", reason) rather than an error so the reason lands in the
// ledger verbatim.
func tokenFromGlabConfig(path, host string) (token, outcome string) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", "no such file"
		}
		return "", "unreadable: " + err.Error()
	}
	var cfg struct {
		Hosts map[string]struct {
			Token string `yaml:"token"`
		} `yaml:"hosts"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return "", "not parseable as glab config"
	}
	h, ok := cfg.Hosts[host]
	if !ok {
		return "", "no entry for this host"
	}
	if strings.TrimSpace(h.Token) == "" {
		return "", "host present but no token (keyring?)"
	}
	return strings.TrimSpace(h.Token), "found"
}

// tokenFromGlab asks glab for the token. This replaces a call to
// `glab auth token --hostname <host>` — a subcommand that has NEVER existed in any
// glab version (upstream internal/commands/auth/ has login, logout, status, docker,
// generate; there is no token), so that middle step could never resolve anything.
//
// Two verified hazards make the guards here mandatory rather than defensive:
//
//   - The child environment MUST be scrubbed. `GITLAB_TOKEN=DECOY glab config get
//     token --host totally-unknown.example.com` echoes DECOY at exit 0, so an
//     unscrubbed child launders the env probe back as a "glab" source and reports the
//     wrong origin in a diagnostic whose whole job is reporting the origin.
//   - Output MUST be validated, not merely non-empty. `glab auth token` with no flag
//     exits 0 and prints 742 bytes of help text to STDOUT; a predicate of
//     "err == nil && output != ”" would hand that to the broker as a credential.
//     Exit status is not a usable signal either: an unknown host also exits 0, with
//     empty stdout.
func tokenFromGlab(host string) (token, outcome string) {
	if _, err := exec.LookPath("glab"); err != nil {
		return "", "glab not on PATH"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "glab", "config", "get", "token", "--host", host)
	cmd.Env = scrubbedEnv()
	out, err := cmd.Output()
	if err != nil {
		return "", "glab reported no token"
	}
	t := strings.TrimSpace(string(out))
	if t == "" {
		return "", "glab has no token for this host"
	}
	if !looksLikeToken(t) {
		return "", "glab printed something that is not a token"
	}
	return t, "found"
}

// scrubbedEnv is the parent environment minus every variable that would make glab
// echo a value we already probed ourselves. See tokenFromGlab.
func scrubbedEnv() []string {
	drop := map[string]bool{"GITLAB_HOST": true}
	for _, v := range patEnvVars {
		drop[v] = true
	}
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); ok && drop[k] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// looksLikeToken rejects help text, banners and update notices. A token is one line
// with no whitespace; anything else is a tool talking to a human.
func looksLikeToken(s string) bool {
	if len(s) < 8 || len(s) > 512 {
		return false
	}
	return !strings.ContainsAny(s, " \t\r\n")
}
