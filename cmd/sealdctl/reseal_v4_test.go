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

// The CLI seal/reseal path must ONLY emit v4. The legacy v3 emitters
// (SealBundleV2 / SignBundleFile) still exist as internal builders that tests use
// to construct v2/v3 fixtures for the read + migrate escape hatch — but the TOOL
// must never call them, or `seal` silently writes a deprecated format again (the
// footgun this cutover removes). cmdSealV2 emits v4 via SealBundleV4 +
// SignBundleFileV4 exclusively; a repo that isn't on v4 is refused, not downgraded.
func TestCLIEmitsV4Only(t *testing.T) {
	body := funcBody(t, "cmdSealV2")
	for _, legacy := range []string{"SealBundleV2(", "SignBundleFile("} {
		if strings.Contains(body, legacy) {
			t.Errorf(`cmdSealV2 calls the legacy v3 emitter %s.

The CLI must emit v4 only (SealBundleV4 + SignBundleFileV4). Emitting v3 from the
tool is the deprecated-format footgun the fleet cutover removed; a non-v4 repo
must be refused with a migrate-v4 pointer, never silently written as v3.`, legacy)
		}
	}
	for _, want := range []string{"SealBundleV4(", "SignBundleFileV4("} {
		if !strings.Contains(body, want) {
			t.Errorf("cmdSealV2 does not call %s — the CLI emit path must produce v4", want)
		}
	}
}
