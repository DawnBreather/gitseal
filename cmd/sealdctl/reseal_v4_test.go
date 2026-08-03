package main

import (
	"strings"
	"testing"
)

// reseal and seal share cmdSealV2, which needs a per-env recipient/cluster map.
// On a v4 (ADR-030) repo that map lives in the broker registry snapshot, NOT in
// the collapsed `recipient:`-only .seald/repo.yaml — so both entry points must
// resolve their config through resolveRC (snapshot-backed, v4-aware), never the
// raw client.LoadRepoConfig, which returns the recipient-only shape and makes
// cmdSealV2 dead-end on "needs a v2 repo.yaml with an env_cluster map".
//
// REGRESSION GUARD: cmdSeal already used resolveRC, but
// cmdReseal used client.LoadRepoConfig directly, so `reseal --svc … --env …` was
// impossible on every v4 repo in the fleet while `seal` worked. A comment cannot
// hold this — the two commands look interchangeable and drifted apart silently.
var mustResolveViaSnapshot = []string{"cmdSeal", "cmdReseal"}

func TestSealResealResolveViaSnapshot(t *testing.T) {
	for _, fn := range mustResolveViaSnapshot {
		body := funcBody(t, fn)
		if strings.Contains(body, "client.LoadRepoConfig(") {
			t.Errorf(`%s calls client.LoadRepoConfig directly.

seal/reseal fan a change out per-env, which needs each env's recipient — on a v4
repo that comes from the registry snapshot, so config MUST be resolved with
resolveRC (which fills a recipient-only repo.yaml from /v1/registry/snapshot).
A raw client.LoadRepoConfig returns the collapsed v4 shape with an empty
env_cluster map, and cmdSealV2 then fails "needs a v2 repo.yaml with an
env_cluster map (none found)". Use resolveRC(".").`, fn)
		}
		if !strings.Contains(body, "resolveRC(") {
			t.Errorf("%s does not call resolveRC; it must resolve config through the "+
				"snapshot-backed resolver so a v4 recipient-only repo.yaml works", fn)
		}
	}
}
