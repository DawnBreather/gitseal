package client

import (
	"fmt"
	"sort"

	"github.com/dawnbreather/gitseal/internal/crypto"
)

// VerifyResult is the outcome of auditing one SealedBundle. Violations are hard
// failures that MUST red CI (exit non-zero); Warnings are advisories that MUST
// be surfaced but MUST NOT fail the pipeline on their own. Keeping the two in
// distinct fields makes it structurally impossible for the CLI to accidentally
// count an advisory toward its exit tally.
type VerifyResult struct {
	Violations []string // hard failures — exit non-zero
	Warnings   []string // advisories — print, do not fail
}

// OK reports whether the bundle passed the audit (no hard violations). Warnings
// do not affect OK.
func (r VerifyResult) OK() bool { return len(r.Violations) == 0 }

// VerifyBundle audits a SealedBundle against the repo's cluster registry
// (RepoConfig) and returns a VerifyResult separating hard Violations from
// advisory Warnings. A result with no Violations means the bundle passed. This
// is gitseal's decrypt-free CI tripwire (mandatory gate #1): it never needs a
// private key.
//
// v4 (ADR-030) is the CURRENT format and the only one that passes clean. The
// legacy formats (v1/v2/v3) are DEPRECATED: a well-formed one still runs its
// structural checks, but it earns a deprecation notice — an advisory Warning in
// the migration window (non-strict), a hard Violation under --strict — so CI can
// flag un-migrated bundles without reding the pipeline until the fleet cuts over.
//
// Version dispatch is a single switch keyed on b.Version, and every per-env
// version shares ONE structural checker (verifyNormalizedSections for v3/v4,
// verifyV2Registry for v2). Adding a version cannot leave a stale `== V3` behind
// that silently drops the current format into the legacy bucket — which is
// exactly the hole that let `verify --strict` reject every v4 bundle as an
// un-migrated v1 before this switch existed.
//
// For a v3/v4 bundle the normalized checks are:
//  1. every env declared in rc.EnvCluster is present in b.Envs (a missing env
//     means the bundle stopped covering an env the repo still ships).
//  2. no env section carries a cluster label (normalized — env→cluster lives in
//     the registry, not the file).
//  3. every entry ciphertext has EXACTLY 2 recipient stanzas ([human, that env's
//     one cluster]). count==3 catches the FORBIDDEN cross-cluster over-seal.
//
// For a v2 bundle the (deprecated) registry checks additionally assert the
// recipients registry (human + referenced clusters) and per-env cluster labels.
//
// A v1 (flat) bundle carries no per-env structure to inspect: it gets only the
// deprecation notice (advisory / strict as above). A v1 bundle cannot be
// migrate-v4'd in place — it must be re-sealed — so its notice says so.
//
// L1 RESIDUAL — what verify CANNOT catch: age does not expose the recipient's
// long-term age1… pubkey on the wire (lessons.md L1), so from a ciphertext alone
// verify can only observe the stanza COUNT, never WHICH keys a stanza was sealed
// to. Consequently verify cannot detect an entry sealed to [human, WRONG-single-
// cluster] when the wrong cluster still yields stanza-count 2 AND the section's
// Cluster label was faked consistently to match it. That residual is covered by
// (a) the materialize-time cluster cross-check (gate #2, fail-closed, Phase 4) —
// the pod identity simply cannot decrypt an entry not sealed to its cluster —
// and (b) the fact that only an authorized keyholder can produce a validly-
// sealed entry in the first place. verify is the cheap early tripwire, not the
// isolation guarantee.
func VerifyBundle(b *SealedBundle, rc *RepoConfig, strict bool) VerifyResult {
	var res VerifyResult

	switch b.Version {
	case BundleVersionV4:
		// current, normalized — the only clean-passing format. No deprecation.
		verifyNormalizedSections(b, rc, &res)

	case BundleVersionV3:
		// normalized like v4, but a DEPRECATED format: run the same structural
		// checks, then record the deprecation notice.
		verifyNormalizedSections(b, rc, &res)
		legacyVersionNotice(b.Version, false, strict, &res)

	case BundleVersionV2:
		// per-env with a recipients registry + cluster labels — DEPRECATED.
		verifyV2Registry(b, rc, &res)
		legacyVersionNotice(b.Version, false, strict, &res)

	default:
		// v1 (flat) or unversioned legacy: no per-env structure to inspect, and
		// no in-place migrate-v4 (a flat bundle must be re-sealed).
		legacyVersionNotice(b.Version, true, strict, &res)
	}

	return res
}

// legacyVersionNotice records that a bundle uses a DEPRECATED format (v1/v2/v3;
// v4 is current). Non-strict → an advisory Warning so CI does not red on a
// not-yet-migrated bundle; --strict → a hard Violation. The message always names
// the version and the word "deprecated" so a human sees which format to leave and
// how. flat=true (v1) reseal instead of migrate-v4, since a flat bundle has no
// per-env sections to normalize.
func legacyVersionNotice(version string, flat, strict bool, res *VerifyResult) {
	how := "migrate to v4 (sealdctl migrate-v4)"
	if flat {
		how = "re-seal to v4 (sealdctl seal)"
	}
	if strict {
		res.Violations = append(res.Violations,
			fmt.Sprintf("%s bundle format is deprecated (strict): version=%q, %s", version, version, how))
	} else {
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("%s bundle format is deprecated: version=%q, %s (advisory)", version, version, how))
	}
}

// verifyNormalizedSections runs the decrypt-free structural checks shared by
// every normalized per-env bundle (v3 and v4): every declared env present, no
// stray cluster label, and every entry sealed to EXACTLY 2 recipient stanzas
// [human, that env's cluster]. The env→cluster/recipient MATCH is a registry-time
// check, not here. This is the single checker both v3 and v4 funnel through, so
// the current format can never diverge from the legacy-normalized one by accident.
func verifyNormalizedSections(b *SealedBundle, rc *RepoConfig, res *VerifyResult) {
	for _, env := range sortedKeys(rc.EnvCluster) {
		if _, ok := b.Envs[env]; !ok {
			res.Violations = append(res.Violations, fmt.Sprintf("env %q declared in repo.yaml env_cluster is missing from the bundle", env))
		}
	}
	for _, env := range sortedKeys(b.Envs) {
		sec := b.Envs[env]
		if sec.Cluster != "" {
			res.Violations = append(res.Violations, fmt.Sprintf("env %q: normalized bundle must not carry a cluster label", env))
		}
		checkStanzaCounts(b, env, sec, res)
	}
}

// verifyV2Registry runs the (deprecated) v2 checks: the recipients registry
// (human + referenced clusters must match the repo) plus per-env cluster labels,
// on top of the shared stanza-count check.
func verifyV2Registry(b *SealedBundle, rc *RepoConfig, res *VerifyResult) {
	// (4a) human recipient must be present and match the repo's human recipient.
	if h, ok := b.Recipients["human"]; !ok {
		res.Violations = append(res.Violations, "recipients registry is missing the \"human\" key")
	} else if rc.Recipient != "" && h != rc.Recipient {
		res.Violations = append(res.Violations, fmt.Sprintf("recipients[human] %q != repo.yaml recipient %q", h, rc.Recipient))
	}

	// (1) every env the repo registry declares must be present in the bundle.
	for _, env := range sortedKeys(rc.EnvCluster) {
		if _, ok := b.Envs[env]; !ok {
			res.Violations = append(res.Violations, fmt.Sprintf("env %q declared in repo.yaml env_cluster is missing from the bundle", env))
		}
	}

	// Walk the bundle's env sections in a deterministic order.
	for _, env := range sortedKeys(b.Envs) {
		sec := b.Envs[env]

		// (2) the section's declared cluster must match the repo registry.
		wantCluster, mapped := rc.EnvCluster[env]
		switch {
		case !mapped:
			res.Violations = append(res.Violations, fmt.Sprintf("env %q present in bundle but not mapped in repo.yaml env_cluster", env))
		case sec.Cluster != wantCluster:
			res.Violations = append(res.Violations, fmt.Sprintf("env %q section cluster %q != repo.yaml env_cluster %q", env, sec.Cluster, wantCluster))
		}

		// (4b) the cluster this section references must be present in the bundle's
		// recipients registry; where the repo also declares it, they must match.
		if sec.Cluster != "" {
			if r, ok := b.Recipients[sec.Cluster]; !ok {
				res.Violations = append(res.Violations, fmt.Sprintf("env %q references cluster %q absent from recipients registry", env, sec.Cluster))
			} else if want, ok := rc.Clusters[sec.Cluster]; ok && r != want {
				res.Violations = append(res.Violations, fmt.Sprintf("recipients[%s] %q != repo.yaml clusters[%s] %q", sec.Cluster, r, sec.Cluster, want))
			}
		}

		checkStanzaCounts(b, env, sec, res)
	}
}

// checkStanzaCounts asserts every entry in one env section decodes to a valid age
// ciphertext with EXACTLY 2 recipient stanzas [human, cluster]. Shared by the v2
// and normalized (v3/v4) checkers so the tripwire reads identically everywhere.
func checkStanzaCounts(b *SealedBundle, env string, sec EnvSection, res *VerifyResult) {
	for _, name := range sortedKeys(sec.Entries) {
		ct := b.EnvCiphertext(env, name)
		if ct == nil {
			res.Violations = append(res.Violations, fmt.Sprintf("%s/%s: unreadable (bad base64) entry", env, name))
			continue
		}
		n, err := crypto.RecipientStanzaCount(ct)
		if err != nil {
			res.Violations = append(res.Violations, fmt.Sprintf("%s/%s: not a valid age ciphertext: %v", env, name, err))
			continue
		}
		if n != 2 {
			res.Violations = append(res.Violations, fmt.Sprintf("%s/%s: %d recipient stanzas, want 2 [human, cluster]", env, name, n))
		}
	}
}

// sortedKeys returns the sorted keys of any string-keyed map (deterministic
// violation ordering + stable output).
func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
