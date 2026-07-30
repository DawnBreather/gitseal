package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// RemoteSignerResolver implements SignerResolver against the broker's
// /v1/signer/resolve endpoint: it resolves a signer fingerprint to its registered
// public key + LIVE project level. Used by `verify --authz` (CI) to enforce
// per-env-section signatures without holding the user registry. Fail-closed: any
// transport/parse error → the section is treated as unresolvable (deny).
type RemoteSignerResolver struct {
	BrokerURL string
	ProjectID int64
	// cache within one verify run (a section's signer is looked up once).
	cache map[string]remoteSigner
}

type remoteSigner struct {
	registered  bool
	pub         ssh.PublicKey
	level       int
	withProject bool // true if this answer came from a project-scoped query (level is meaningful)
}

type signerResolveResponse struct {
	Registered bool   `json:"registered"`
	PubKey     string `json:"pubkey"`
	UserID     int64  `json:"user_id"`
	LiveLevel  int    `json:"live_level"`
}

// Registered reports whether the broker knows this fingerprint, WITHOUT asking for a
// project level.
//
// The omission of project_id is load-bearing, not tidiness: signer_endpoint.go gates
// the live GitLab members/all call on project_id, so a fingerprint-only query costs
// one in-memory map lookup and generates zero GitLab traffic. /v1/signer/resolve is
// unauthenticated and has no rate cap of its own (the maxNonces cap protects only the
// challenge store), so the unseal path — which calls this once per agent key on every
// run — must stay on the cheap branch. `doctor` asks for the level, once, on purpose.
//
// A transport error is returned as an error and must NOT be read as "unregistered":
// the caller has to distinguish "the broker says no" from "the broker did not answer",
// or a broker blip silently switches the developer onto a different credential.
func (r *RemoteSignerResolver) Registered(fp string) (bool, error) {
	s, err := r.fetchWith(fp, false)
	if err != nil {
		return false, err
	}
	return s.registered, nil
}

func (r *RemoteSignerResolver) fetch(fp string) (remoteSigner, error) {
	return r.fetchWith(fp, true)
}

func (r *RemoteSignerResolver) fetchWith(fp string, withProject bool) (remoteSigner, error) {
	if r.cache == nil {
		r.cache = map[string]remoteSigner{}
	}
	// Cache only the richer (project-scoped) answer under the bare fingerprint, so a
	// cheap Registered() probe cannot poison a later LiveLevelFor() with level 0.
	if s, ok := r.cache[fp]; ok && (withProject == s.withProject) {
		return s, nil
	}
	u := strings.TrimRight(r.BrokerURL, "/") + "/v1/signer/resolve?fingerprint=" + url.QueryEscape(fp)
	if withProject {
		u += "&project_id=" + strconv.FormatInt(r.ProjectID, 10)
	}
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return remoteSigner{}, fmt.Errorf("signer resolve request: %w", err)
	}
	// Same Cloudflare Access headers UnsealSSH sends, so the probe and the unseal cannot
	// disagree about whether the broker is reachable.
	if id := os.Getenv("SEALD_CF_CLIENT_ID"); id != "" {
		req.Header.Set("CF-Access-Client-Id", id)
		req.Header.Set("CF-Access-Client-Secret", os.Getenv("SEALD_CF_CLIENT_SECRET"))
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return remoteSigner{}, fmt.Errorf("signer resolve unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return remoteSigner{}, fmt.Errorf("signer resolve returned %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out signerResolveResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return remoteSigner{}, fmt.Errorf("signer resolve parse: %w", err)
	}
	s := remoteSigner{registered: out.Registered, level: out.LiveLevel, withProject: withProject}
	if out.Registered && out.PubKey != "" {
		pub, err := ParseAuthorizedKey(out.PubKey)
		if err != nil {
			return remoteSigner{}, fmt.Errorf("signer resolve bad pubkey: %w", err)
		}
		s.pub = pub
	}
	r.cache[fp] = s
	return s, nil
}

// PubKeyFor implements SignerResolver (ok=false if unregistered or on error).
func (r *RemoteSignerResolver) PubKeyFor(fingerprint string) (ssh.PublicKey, bool) {
	s, err := r.fetch(fingerprint)
	if err != nil || !s.registered || s.pub == nil {
		return nil, false
	}
	return s.pub, true
}

// LiveLevelFor implements SignerResolver (error → caller fails closed).
func (r *RemoteSignerResolver) LiveLevelFor(fingerprint string) (int, error) {
	s, err := r.fetch(fingerprint)
	if err != nil {
		return 0, err
	}
	return s.level, nil
}
