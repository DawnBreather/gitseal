// Command demoserver runs the REAL gitseal broker in front of a tiny in-process
// stub GitLab, so the sealdctl docs GIFs (and any curious contributor) can drive a
// full seal → unseal → env cycle locally, with no cluster, no real GitLab, and no
// real secrets. It is a documentation/demo aid — never deployed.
//
// It mints a project key + two "cluster" keys, seeds the broker keystore + registry
// in memory, and models the three GitLab calls the broker makes on the PAT path
// (personal_access_tokens/self, user, projects/:id/members/all/:uid). A single demo
// PAT ("demo-pat") is treated as a Maintainer (level 40) on the demo project, so an
// unseal succeeds and `env list` shows "can seal".
//
// Usage (normally invoked by demo/setup.sh, not by hand):
//
//	go run ./demo/demoserver -listen 127.0.0.1:8899 -state /tmp/gitseal-demo/state \
//	  -ssh-pubkey /tmp/gitseal-demo/state/demo_ssh_key.pub
//
// It writes the project's PUBLIC recipient to <state>/recipient.txt so the setup
// script can build .seald/repo.yaml, and prints the broker URL on stdout.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dawnbreather/gitseal/internal/broker"
	"github.com/dawnbreather/gitseal/internal/crypto"
)

const (
	demoPID    = 4242
	demoPAT    = "demo-pat"
	demoUserID = 7
	demoLevel  = 40 // Maintainer → can read prod (level 40) and staging (30)
	latestVer  = "v0.1.5"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8899", "listen address")
	state := flag.String("state", "/tmp/gitseal-demo/state", "state dir (recipient.txt is written here)")
	sshPubPath := flag.String("ssh-pubkey", "", "path to a demo SSH public key to register (enables the preferred SSH challenge-auth path)")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

	// mint the demo keys (fresh each run — nothing persists, nothing real).
	proj, err := crypto.GenerateRepoKey()
	must(err)
	prodC, err := crypto.GenerateRepoKey()
	must(err)
	stagC, err := crypto.GenerateRepoKey()
	must(err)

	if err := os.MkdirAll(*state, 0o755); err != nil {
		must(err)
	}
	must(os.WriteFile(filepath.Join(*state, "recipient.txt"), []byte(proj.Recipient+"\n"), 0o644))
	// cluster recipients too, so the setup script can write a self-contained
	// repo.yaml if it ever wants the offline path.
	must(os.WriteFile(filepath.Join(*state, "clusters.tsv"),
		[]byte(fmt.Sprintf("prod-cluster\t%s\nstaging-cluster\t%s\n", prodC.Recipient, stagC.Recipient)), 0o644))
	// DEMO-ONLY: persist the private identities so the setup can verify decryption
	// locally (never do this for a real key — the broker exists so the private key
	// never leaves it). Everything here is a throwaway synthetic key.
	must(os.WriteFile(filepath.Join(*state, "project.identity"), []byte(proj.Identity+"\n"), 0o600))
	must(os.WriteFile(filepath.Join(*state, "identities.tsv"),
		[]byte(fmt.Sprintf("project\t%s\nprod-cluster\t%s\nstaging-cluster\t%s\n",
			proj.Identity, prodC.Identity, stagC.Identity)), 0o600))

	// stub GitLab: the three calls the broker makes on the PAT path.
	gl := http.NewServeMux()
	gl.HandleFunc("/api/v4/personal_access_tokens/self", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != demoPAT {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"active": true, "revoked": false, "scopes": []string{"read_api"}})
	})
	gl.HandleFunc("/api/v4/user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != demoPAT {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": demoUserID, "username": "demo", "state": "active", "bot": false})
	})
	gl.HandleFunc("/api/v4/users/", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"id": demoUserID, "state": "active", "bot": false})
	})
	gl.HandleFunc("/api/v4/projects/", func(w http.ResponseWriter, r *http.Request) {
		// .../members/all/:uid → effective level (demo PAT = Maintainer on demoPID).
		if strings.Contains(r.URL.Path, "/members/all/") && r.Header.Get("PRIVATE-TOKEN") == demoPAT {
			json.NewEncoder(w).Encode(map[string]any{"id": demoUserID, "access_level": demoLevel})
			return
		}
		w.WriteHeader(404)
	})
	glSrv := &http.Server{Handler: gl}
	glLn, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go glSrv.Serve(glLn)
	gitlabURL := "http://" + glLn.Addr().String()

	// Register the demo SSH key so the PREFERRED challenge-auth path works, not just
	// PAT. The broker resolves fp→(uid, key) from Registry.Users/UserKeys when no
	// GitLab-backed Identity index is present (resolveSigner fallback).
	users := map[string]int64{}
	userKeys := map[string]string{}
	if *sshPubPath != "" {
		raw, rerr := os.ReadFile(*sshPubPath)
		must(rerr)
		pk, _, _, _, perr := ssh.ParseAuthorizedKey(raw)
		must(perr)
		fp := ssh.FingerprintSHA256(pk)
		users[fp] = demoUserID
		userKeys[fp] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	}

	// the real broker, wired to the stub GitLab + in-memory keystore/registry.
	b := &broker.Broker{
		GitLabBaseURL: gitlabURL,
		Keys:          &broker.KeyStore{Identities: map[int64]string{demoPID: proj.Identity}},
		Registry: &broker.Registry{
			Projects: map[string]broker.ProjectEntry{
				proj.Recipient: {
					ProjectID:         demoPID,
					EnvCluster:        map[string]string{"prod": "prod-cluster", "staging": "staging-cluster"},
					EnvMinLevel:       map[string]int{"prod": 40, "staging": 30},
					ClusterRecipients: map[string]string{"prod-cluster": prodC.Recipient, "staging-cluster": stagC.Recipient},
				},
			},
			Users:    users,
			UserKeys: userKeys,
		},
		// SSH challenge-auth (preferred path): the ServiceToken authorizes the leg-D
		// member lookup on behalf of an SSH-authed caller; here the demo PAT doubles
		// as that service token against the stub GitLab.
		ServiceToken:        demoPAT,
		Challenges:          broker.NewChallengeStore(2 * time.Minute),
		LatestClientVersion: latestVer,
		Logger:              log,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/unseal", b.HandleUnseal)
	mux.HandleFunc("/v1/challenge", b.HandleChallenge)
	mux.HandleFunc("/v1/registry/snapshot", b.HandleRegistrySnapshot)
	mux.HandleFunc("/healthz", b.HandleHealthz)
	mux.HandleFunc("/readyz", b.HandleReadyz)

	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	ln, err := net.Listen("tcp", *listen)
	must(err)
	fmt.Printf("demo broker: http://%s  (project pubkey in %s/recipient.txt)\n", ln.Addr().String(), *state)
	fmt.Printf("demo PAT: %s  (Maintainer on project %d)\n", demoPAT, demoPID)
	must(srv.Serve(ln))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "demoserver:", err)
		os.Exit(1)
	}
}
