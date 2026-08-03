package client

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/dawnbreather/gitseal/internal/crypto"
)

// hasViol reports whether any violation string contains substr (case-sensitive).
func hasViol(viols []string, substr string) bool {
	for _, v := range viols {
		if strings.Contains(v, substr) {
			return true
		}
	}
	return false
}

// sealTo is a test helper: seal "x" to the given recipients and return the
// base64-encoded ciphertext (the on-disk entry form).
func sealTo(t *testing.T, projectID int64, recipients ...string) string {
	t.Helper()
	ct, err := crypto.SealMulti([]byte("x"), recipients, projectID, "K", crypto.DefaultMinAccessLevel)
	if err != nil {
		t.Fatalf("SealMulti: %v", err)
	}
	return base64.StdEncoding.EncodeToString(ct)
}

// v2rc builds a canonical v2 RepoConfig for tests: one human + G(example)/
// S(staging), prod+preprod→example, staging→staging.
func v2rc(t *testing.T, human, g, s string) *RepoConfig {
	t.Helper()
	return &RepoConfig{
		ProjectID: 338,
		Recipient: human,
		Clusters:  map[string]string{"example": g, "staging": s},
		EnvCluster: map[string]string{
			"prod":    "example",
			"preprod": "example",
			"staging": "staging",
		},
	}
}

// TestVerifyBundleHappy: a well-formed bundle built by SealBundleV2 (which emits
// v3 — the normalized-but-DEPRECATED format). It is structurally valid, so it
// earns NO hard violation in non-strict mode; but as a deprecated format it earns
// a deprecation warning, and --strict turns that into a hard violation. (A clean
// CURRENT-format pass with zero warnings is TestVerifyBundleV4Happy.)
func TestVerifyBundleHappy(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)

	path := t.TempDir() + "/geo.app.json"
	resolved := map[string]map[string]string{
		"prod":    {"A": "1", "B": "2"},
		"preprod": {"A": "1"},
		"staging": {"A": "9"},
	}
	if _, err := SealBundleV2(path, human.Recipient, rc.Clusters, rc.EnvCluster, 338, 30, resolved); err != nil {
		t.Fatalf("SealBundleV2: %v", err)
	}
	b, err := LoadBundle(path)
	if err != nil {
		t.Fatalf("LoadBundle: %v", err)
	}
	if b.Version != BundleVersionV3 {
		t.Fatalf("SealBundleV2 must emit v3, got %q", b.Version)
	}
	// Structurally clean → no hard violations non-strict, but a deprecation warning.
	nonStrict := VerifyBundle(b, rc, false)
	if len(nonStrict.Violations) != 0 {
		t.Fatalf("expected 0 hard violations (structurally valid), got: %v", nonStrict.Violations)
	}
	if !hasViol(nonStrict.Warnings, "v3") || !hasViol(nonStrict.Warnings, "deprecated") {
		t.Fatalf("expected a v3 deprecation warning, got: %v", nonStrict.Warnings)
	}
	// --strict: the deprecated format becomes a hard violation.
	if res := VerifyBundle(b, rc, true); res.OK() {
		t.Fatalf("strict: expected a hard v3 deprecation violation, got none")
	}
}

// TestVerifyBundleTamperedClusterLabel: [SECURITY] an env section whose declared
// Cluster does not match rc.EnvCluster is a violation. This is the realizable
// catch (stanza count is still 2, so the count check alone would pass).
func TestVerifyBundleTamperedClusterLabel(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)

	// Hand-build: prod section correctly sealed to [human, G] but the section's
	// Cluster label is faked to "staging" while rc.EnvCluster["prod"]=="example".
	b := &SealedBundle{
		Kind: "SealedBundle", Version: "v2", ProjectID: 338, MinAccessLevel: 30,
		Recipients: map[string]string{"human": human.Recipient, "example": g.Recipient, "staging": s.Recipient},
		Envs: map[string]EnvSection{
			"prod":    {Cluster: "staging", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"preprod": {Cluster: "example", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"staging": {Cluster: "staging", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, s.Recipient)}},
		},
	}
	viols := VerifyBundle(b, rc, false).Violations
	if !hasViol(viols, "prod") || !hasViol(viols, "cluster") {
		t.Fatalf("expected a prod cluster-mismatch violation, got: %v", viols)
	}
}

// TestVerifyBundleThreeStanzas: [SECURITY] an entry sealed to [human, G, S]
// (the FORBIDDEN cross-cluster over-seal) has 3 stanzas → count!=2 violation.
func TestVerifyBundleThreeStanzas(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)

	b := &SealedBundle{
		Kind: "SealedBundle", Version: "v2", ProjectID: 338, MinAccessLevel: 30,
		Recipients: map[string]string{"human": human.Recipient, "example": g.Recipient, "staging": s.Recipient},
		Envs: map[string]EnvSection{
			"prod":    {Cluster: "example", Entries: map[string]string{"LEAK": sealTo(t, 338, human.Recipient, g.Recipient, s.Recipient)}},
			"preprod": {Cluster: "example", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"staging": {Cluster: "staging", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, s.Recipient)}},
		},
	}
	viols := VerifyBundle(b, rc, false).Violations
	if !hasViol(viols, "LEAK") || !hasViol(viols, "prod") {
		t.Fatalf("expected a prod/LEAK stanza-count violation, got: %v", viols)
	}
}

// TestVerifyBundleMissingEnv: an env declared in rc.EnvCluster but absent from
// the bundle's Envs is a violation.
func TestVerifyBundleMissingEnv(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)

	b := &SealedBundle{
		Kind: "SealedBundle", Version: "v2", ProjectID: 338, MinAccessLevel: 30,
		Recipients: map[string]string{"human": human.Recipient, "example": g.Recipient, "staging": s.Recipient},
		Envs: map[string]EnvSection{
			// prod + staging present; preprod (in rc.EnvCluster) is MISSING.
			"prod":    {Cluster: "example", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"staging": {Cluster: "staging", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, s.Recipient)}},
		},
	}
	viols := VerifyBundle(b, rc, false).Violations
	if !hasViol(viols, "preprod") {
		t.Fatalf("expected a missing-env (preprod) violation, got: %v", viols)
	}
}

// TestVerifyBundleHumanRecipientMismatch: b.Recipients["human"] must equal
// rc.Recipient; a mismatch (or absent human) is a violation.
func TestVerifyBundleHumanRecipientMismatch(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	other, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)

	b := &SealedBundle{
		Kind: "SealedBundle", Version: "v2", ProjectID: 338, MinAccessLevel: 30,
		Recipients: map[string]string{"human": other.Recipient, "example": g.Recipient, "staging": s.Recipient},
		Envs: map[string]EnvSection{
			"prod":    {Cluster: "example", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"preprod": {Cluster: "example", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"staging": {Cluster: "staging", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, s.Recipient)}},
		},
	}
	viols := VerifyBundle(b, rc, false).Violations
	if !hasViol(viols, "human") {
		t.Fatalf("expected a human-recipient mismatch violation, got: %v", viols)
	}
}

// TestVerifyBundleMissingClusterRecipient: an env's declared cluster must be
// present in b.Recipients; if a referenced cluster is absent from the registry
// it is a violation.
func TestVerifyBundleMissingClusterRecipient(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)

	b := &SealedBundle{
		Kind: "SealedBundle", Version: "v2", ProjectID: 338, MinAccessLevel: 30,
		// "example" recipient deliberately missing from the registry.
		Recipients: map[string]string{"human": human.Recipient, "staging": s.Recipient},
		Envs: map[string]EnvSection{
			"prod":    {Cluster: "example", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"preprod": {Cluster: "example", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"staging": {Cluster: "staging", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, s.Recipient)}},
		},
	}
	viols := VerifyBundle(b, rc, false).Violations
	if !hasViol(viols, "example") {
		t.Fatalf("expected a missing cluster-recipient violation, got: %v", viols)
	}
}

// v1Bundle builds a minimal v1 (flat) bundle for the migration-window tests.
func v1Bundle(t *testing.T, human string) *SealedBundle {
	t.Helper()
	return &SealedBundle{
		Kind: "SealedBundle", Version: "v1", ProjectID: 338, MinAccessLevel: 30,
		Recipient: human,
		Entries:   map[string]string{"A": sealTo(t, 338, human)}, // 1-recipient v1-style entry
	}
}

// TestVerifyBundleV1Advisory: a v1 bundle → single advisory WARNING (no hard
// violation) in non-strict mode; a HARD violation (no warning) in strict mode.
func TestVerifyBundleV1Advisory(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)
	b := v1Bundle(t, human.Recipient)

	nonStrict := VerifyBundle(b, rc, false)
	if len(nonStrict.Violations) != 0 {
		t.Fatalf("v1 non-strict: expected zero hard violations, got: %v", nonStrict.Violations)
	}
	if len(nonStrict.Warnings) != 1 || !hasViol(nonStrict.Warnings, "v1") {
		t.Fatalf("v1 non-strict: expected exactly one v1 warning, got: %v", nonStrict.Warnings)
	}

	strict := VerifyBundle(b, rc, true)
	if !hasViol(strict.Violations, "v1") {
		t.Fatalf("v1 strict: expected a hard v1 violation, got: %v", strict.Violations)
	}
	if len(strict.Warnings) != 0 {
		t.Fatalf("v1 strict: expected no warnings (v1 is a hard failure), got: %v", strict.Warnings)
	}
}

// TestVerifyBundleV1NonStrictVsStrict pins the CLI-adjacent exit semantics: the
// same v1 bundle must PASS (no hard violation) in the default migration-window
// mode — so wiring verify into CI does not red the pipeline on un-migrated
// bundles — while --strict turns it into a hard violation. This is the exact
// behavior cmdVerify keys its exit code off (res.Violations only).
func TestVerifyBundleV1NonStrictVsStrict(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)
	b := v1Bundle(t, human.Recipient)

	// Non-strict: no hard violation (verify would exit 0) but a visible warning.
	nonStrict := VerifyBundle(b, rc, false)
	if !nonStrict.OK() {
		t.Fatalf("v1 non-strict: expected OK() (no hard violation), got: %v", nonStrict.Violations)
	}
	if len(nonStrict.Warnings) == 0 {
		t.Fatalf("v1 non-strict: expected a visible warning about the un-migrated bundle")
	}

	// Strict: a hard violation (verify would exit non-zero).
	strict := VerifyBundle(b, rc, true)
	if strict.OK() {
		t.Fatalf("v1 --strict: expected a hard violation (not OK), got none")
	}
	if !hasViol(strict.Violations, "strict") {
		t.Fatalf("v1 --strict: expected the strict v1 violation, got: %v", strict.Violations)
	}
}

// sealV4 seals "x" to [owner, cluster] with the v4 (pubkey-discriminator)
// envelope and returns the base64 on-disk entry form — the v4 twin of sealTo.
func sealV4(t *testing.T, owner string, recipients ...string) string {
	t.Helper()
	ct, err := crypto.SealMultiV4([]byte("x"), recipients, owner, "K", crypto.DefaultMinAccessLevel)
	if err != nil {
		t.Fatalf("SealMultiV4: %v", err)
	}
	return base64.StdEncoding.EncodeToString(ct)
}

// v4Bundle builds a canonical v4 (current, normalized) bundle: three envs, each
// entry sealed to EXACTLY [human, that env's cluster key] and NO cluster label —
// the shape SealBundleV4 emits and the whole fleet commits. envRcpt maps env →
// that env's cluster recipient (prod/preprod share example, staging its own).
func v4Bundle(t *testing.T, human string, envRcpt map[string]string) *SealedBundle {
	t.Helper()
	return &SealedBundle{
		Kind: "SealedBundle", Version: BundleVersionV4,
		Envs: map[string]EnvSection{
			"prod":    {Entries: map[string]string{"A": sealV4(t, human, human, envRcpt["prod"])}},
			"preprod": {Entries: map[string]string{"A": sealV4(t, human, human, envRcpt["preprod"])}},
			"staging": {Entries: map[string]string{"A": sealV4(t, human, human, envRcpt["staging"])}},
		},
	}
}

// TestVerifyBundleV4Happy is the regression guard for the v4-verify hole: a
// well-formed v4 bundle (the CURRENT format) must pass
// verify with ZERO violations AND ZERO warnings, in both non-strict and strict
// mode. Before the fix, VerifyBundle's `!= V2` fall-through treated v4 as a
// legacy v1 bundle, so `verify --strict` hard-failed every v4 bundle with
// `v1 bundle not yet migrated (strict): version="v4"`.
func TestVerifyBundleV4Happy(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)
	b := v4Bundle(t, human.Recipient, map[string]string{
		"prod": g.Recipient, "preprod": g.Recipient, "staging": s.Recipient,
	})

	if res := VerifyBundle(b, rc, false); len(res.Violations) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("v4 non-strict: expected 0 violations/warnings, got: %+v", res)
	}
	if res := VerifyBundle(b, rc, true); len(res.Violations) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("v4 strict: expected 0 violations/warnings, got: %+v", res)
	}
}

// TestVerifyBundleV4ThreeStanzas: [SECURITY] the v4 path must still catch a
// forbidden cross-cluster over-seal ([human, G, S] → 3 stanzas). The decrypt-free
// stanza-count tripwire is exactly what the v1-fallthrough silently disabled for
// v4 bundles.
func TestVerifyBundleV4ThreeStanzas(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)
	b := &SealedBundle{
		Kind: "SealedBundle", Version: BundleVersionV4,
		Envs: map[string]EnvSection{
			"prod":    {Entries: map[string]string{"LEAK": sealV4(t, human.Recipient, human.Recipient, g.Recipient, s.Recipient)}},
			"preprod": {Entries: map[string]string{"A": sealV4(t, human.Recipient, human.Recipient, g.Recipient)}},
			"staging": {Entries: map[string]string{"A": sealV4(t, human.Recipient, human.Recipient, s.Recipient)}},
		},
	}
	viols := VerifyBundle(b, rc, false).Violations
	if !hasViol(viols, "LEAK") || !hasViol(viols, "prod") {
		t.Fatalf("v4: expected a prod/LEAK stanza-count violation, got: %v", viols)
	}
}

// TestVerifyBundleV4MissingEnv: the v4 path must still flag an env declared in
// rc.EnvCluster but absent from the bundle (a bundle that stopped covering an env
// the repo ships).
func TestVerifyBundleV4MissingEnv(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)
	b := &SealedBundle{
		Kind: "SealedBundle", Version: BundleVersionV4,
		Envs: map[string]EnvSection{
			// prod + staging present; preprod (in rc.EnvCluster) is MISSING.
			"prod":    {Entries: map[string]string{"A": sealV4(t, human.Recipient, human.Recipient, g.Recipient)}},
			"staging": {Entries: map[string]string{"A": sealV4(t, human.Recipient, human.Recipient, s.Recipient)}},
		},
	}
	viols := VerifyBundle(b, rc, false).Violations
	if !hasViol(viols, "preprod") {
		t.Fatalf("v4: expected a missing-env (preprod) violation, got: %v", viols)
	}
}

// TestVerifyBundleV4CarriesClusterLabel: a v4/v3 section must NOT carry a cluster
// label (normalized — env→cluster lives in the registry). A stray label is a
// violation, same as the v3 rule.
func TestVerifyBundleV4CarriesClusterLabel(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)
	b := v4Bundle(t, human.Recipient, map[string]string{
		"prod": g.Recipient, "preprod": g.Recipient, "staging": s.Recipient,
	})
	sec := b.Envs["prod"]
	sec.Cluster = "example" // forbidden on a normalized bundle
	b.Envs["prod"] = sec

	viols := VerifyBundle(b, rc, false).Violations
	if !hasViol(viols, "prod") || !hasViol(viols, "cluster label") {
		t.Fatalf("v4: expected a stray-cluster-label violation on prod, got: %v", viols)
	}
}

// TestVerifyBundleV3Deprecated: a well-formed v3 bundle is now DEPRECATED. It
// still passes its structural checks (no hard violation in non-strict), but it
// emits a deprecation WARNING pointing at migrate-v4; --strict turns the stale
// format into a hard violation. This is the read-path half of deprecating v1/v2/v3.
func TestVerifyBundleV3Deprecated(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)

	// Build a clean v2 then normalize to v3 (drops labels/registry) — the same
	// well-formed shape the v3 checks expect.
	path := t.TempDir() + "/svc.app.json"
	resolved := map[string]map[string]string{
		"prod": {"A": "1"}, "preprod": {"A": "1"}, "staging": {"A": "9"},
	}
	if _, err := SealBundleV2(path, human.Recipient, rc.Clusters, rc.EnvCluster, 338, 30, resolved); err != nil {
		t.Fatalf("SealBundleV2: %v", err)
	}
	b, err := LoadBundle(path)
	if err != nil {
		t.Fatalf("LoadBundle: %v", err)
	}
	b.Version = BundleVersionV3
	for env, sec := range b.Envs {
		sec.Cluster = "" // v3 is normalized: no labels
		b.Envs[env] = sec
	}

	nonStrict := VerifyBundle(b, rc, false)
	if len(nonStrict.Violations) != 0 {
		t.Fatalf("v3 non-strict: expected no hard violations (still structurally valid), got: %v", nonStrict.Violations)
	}
	if len(nonStrict.Warnings) != 1 || !hasViol(nonStrict.Warnings, "v3") || !hasViol(nonStrict.Warnings, "deprecated") {
		t.Fatalf("v3 non-strict: expected exactly one v3 deprecation warning, got: %v", nonStrict.Warnings)
	}

	strict := VerifyBundle(b, rc, true)
	if !hasViol(strict.Violations, "v3") || !hasViol(strict.Violations, "deprecated") {
		t.Fatalf("v3 strict: expected a hard v3 deprecation violation, got: %v", strict.Violations)
	}
	if len(strict.Warnings) != 0 {
		t.Fatalf("v3 strict: expected no warnings (deprecated format is a hard failure), got: %v", strict.Warnings)
	}
}

// TestVerifyBundleV2Deprecated: a well-formed v2 bundle is now DEPRECATED —
// structurally valid (no hard violation non-strict) but emits a deprecation
// warning; --strict is a hard violation. Mirrors the v3 deprecation.
func TestVerifyBundleV2Deprecated(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	rc := v2rc(t, human.Recipient, g.Recipient, s.Recipient)

	// Hand-build a well-formed v2 bundle (SealBundleV2 emits v3, so the fixture is
	// constructed directly): recipients registry + per-env cluster labels, each
	// entry sealed to exactly [human, that env's cluster].
	b := &SealedBundle{
		Kind: "SealedBundle", Version: BundleVersionV2, ProjectID: 338, MinAccessLevel: 30,
		Recipients: map[string]string{"human": human.Recipient, "example": g.Recipient, "staging": s.Recipient},
		Envs: map[string]EnvSection{
			"prod":    {Cluster: "example", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"preprod": {Cluster: "example", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, g.Recipient)}},
			"staging": {Cluster: "staging", Entries: map[string]string{"A": sealTo(t, 338, human.Recipient, s.Recipient)}},
		},
	}

	nonStrict := VerifyBundle(b, rc, false)
	if len(nonStrict.Violations) != 0 {
		t.Fatalf("v2 non-strict: expected no hard violations (still structurally valid), got: %v", nonStrict.Violations)
	}
	if !hasViol(nonStrict.Warnings, "v2") || !hasViol(nonStrict.Warnings, "deprecated") {
		t.Fatalf("v2 non-strict: expected a v2 deprecation warning, got: %v", nonStrict.Warnings)
	}

	strict := VerifyBundle(b, rc, true)
	if !hasViol(strict.Violations, "v2") || !hasViol(strict.Violations, "deprecated") {
		t.Fatalf("v2 strict: expected a hard v2 deprecation violation, got: %v", strict.Violations)
	}
}
