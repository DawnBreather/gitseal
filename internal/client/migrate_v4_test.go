package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/dawnbreather/gitseal/internal/crypto"
)

// MigrateBundleToV4 re-seals a v3 bundle to v4: decrypt each entry with
// the human private key, re-encrypt to the SAME [human, cluster] recipients but as
// a v4 envelope embedding the project PUBKEY, then re-sign each section with the
// v4 canonical bytes. Unlike v2→v3 (ciphertext-preserving), this DOES decrypt —
// but the PLAINTEXT is preserved (proven by decrypt-v4 == original), and per-env
// cluster isolation is kept (each env re-encrypts to its own cluster key).
func TestMigrateBundleToV4_ReSealsAndSigns(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey() // example cluster
	s, _ := crypto.GenerateRepoKey() // staging cluster
	clusters := map[string]string{"example": g.Recipient, "staging": s.Recipient}
	envCluster := map[string]string{"prod": "example", "staging": "staging"}

	// build a v3 bundle (SealBundleV2 writes v3) with two envs.
	path := filepath.Join(t.TempDir(), "auth.app.json")
	if _, err := SealBundleV2(path, human.Recipient, clusters, envCluster, 338, 40,
		map[string]map[string]string{
			"prod":    {"DB": "prod-db", "API": "prod-api"},
			"staging": {"DB": "stg-db"},
		}); err != nil {
		t.Fatal(err)
	}

	// signer (a dev key, for attribution)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	signer := NewSSHSignerFrom(mustSigner(t, priv))
	fp := KeyFingerprint(sshPub)

	res, err := MigrateBundleToV4(path, human.Identity, human.Recipient, clusters, envCluster, signer)
	if err != nil {
		t.Fatalf("MigrateBundleToV4: %v", err)
	}
	if res.Fingerprint != fp || len(res.EnvsSigned) != 2 {
		t.Fatalf("bad result: %+v", res)
	}

	b, _ := LoadBundle(path)
	if b.Version != BundleVersionV4 {
		t.Fatalf("version = %q, want v4", b.Version)
	}

	// (1) PLAINTEXT preserved: decrypt each v4 entry with the cluster key for its env.
	check := func(env, key, want, clusterID string) {
		ct := b.EnvCiphertext(env, key)
		pt, _, err := crypto.UnsealVerifiedByKey(ct, []byte(clusterID), human.Recipient)
		if err != nil {
			t.Fatalf("decrypt v4 %s/%s: %v", env, key, err)
		}
		if string(pt) != want {
			t.Fatalf("%s/%s = %q, want %q", env, key, pt, want)
		}
	}
	check("prod", "DB", "prod-db", g.Identity)
	check("prod", "API", "prod-api", g.Identity)
	check("staging", "DB", "stg-db", s.Identity)

	// (2) the human key can ALSO decrypt (broker unseal path) — sealed to [human, cluster].
	if pt, _, err := crypto.UnsealVerifiedByKey(b.EnvCiphertext("prod", "DB"), []byte(human.Identity), human.Recipient); err != nil || string(pt) != "prod-db" {
		t.Fatalf("human key must decrypt v4 prod/DB: %v %q", err, pt)
	}

	// (3) per-cluster isolation intact: staging key CANNOT decrypt the prod section.
	if _, _, err := crypto.UnsealVerifiedByKey(b.EnvCiphertext("prod", "DB"), []byte(s.Identity), human.Recipient); err == nil {
		t.Fatal("SECURITY: staging cluster key decrypted the v4 prod section")
	}

	// (4) signatures verify under the v4 gate (bound to the pubkey, not a numeric id).
	reg := stubResolver{users: map[string]ssh.PublicKey{fp: sshPub}, levels: map[string]int{fp: 50}}
	for _, env := range []string{"prod", "staging"} {
		if err := VerifySectionAuthzV4(human.Recipient, env, b.Envs[env], 40, reg); err != nil {
			t.Fatalf("v4 section %q must pass authz: %v", env, err)
		}
	}
}

// migrate-v4 must be IDEMPOTENT on an already-v4 bundle. On a repo that is
// partway migrated (some bundles v4, some still v3), `migrate-v4 --all` walks
// every bundle — and a v4 input has a PUBKEY discriminator, not a numeric
// project_id, so the v2/v3 decrypt path ("no numeric project id in envelope")
// cannot handle it. An already-v4 bundle is already in the target format, so
// migrate must treat it as a no-op (preserve it byte-for-byte), never fail.
func TestMigrateBundleToV4_IdempotentOnV4(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	clusters := map[string]string{"example": g.Recipient, "staging": s.Recipient}
	envCluster := map[string]string{"prod": "example", "staging": "staging"}

	// build a v3 bundle, migrate it to v4 once.
	path := filepath.Join(t.TempDir(), "svc.app.json")
	if _, err := SealBundleV2(path, human.Recipient, clusters, envCluster, 301, 30,
		map[string]map[string]string{"prod": {"DB": "pd"}, "staging": {"DB": "sd"}}); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer := NewSSHSignerFrom(mustSigner(t, priv))
	if _, err := MigrateBundleToV4(path, human.Identity, human.Recipient, clusters, envCluster, signer); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	before := readFile(t, path)

	// migrate AGAIN — the bundle is already v4. This must NOT error (it used to fail
	// "no numeric project id in envelope") and must report FromVersion v4.
	res, err := MigrateBundleToV4(path, human.Identity, human.Recipient, clusters, envCluster, signer)
	if err != nil {
		t.Fatalf("second migrate (already v4) must be a no-op, got: %v", err)
	}
	if res.FromVersion != BundleVersionV4 {
		t.Fatalf("FromVersion = %q, want v4", res.FromVersion)
	}
	// plaintext still recoverable + still v4.
	b, _ := LoadBundle(path)
	if b.Version != BundleVersionV4 {
		t.Fatalf("version = %q, want v4", b.Version)
	}
	pt, _, err := crypto.UnsealVerifiedByKey(b.EnvCiphertext("prod", "DB"), []byte(g.Identity), human.Recipient)
	if err != nil || string(pt) != "pd" {
		t.Fatalf("prod/DB after idempotent migrate: %q %v", pt, err)
	}
	// and the ciphertext was carried verbatim (a no-op must not churn nonces).
	if readFile(t, path) != before {
		t.Fatal("idempotent migrate must not rewrite an already-v4 bundle")
	}
}

// A PARTIALLY-migrated bundle (one env already v4, another still v3 — a real
// production state) must migrate cleanly. migrate-v4 sniffs each entry's own
// envelope, so v3 entries re-seal to v4 and v4 entries carry verbatim — the file
// `version` (which cannot describe a mixed bundle) is not trusted for the decrypt
// route.
func TestMigrateBundleToV4_MixedPerEnv(t *testing.T) {
	human, _ := crypto.GenerateRepoKey()
	g, _ := crypto.GenerateRepoKey()
	s, _ := crypto.GenerateRepoKey()
	clusters := map[string]string{"example": g.Recipient, "staging": s.Recipient}
	envCluster := map[string]string{"prod": "example", "staging": "staging"}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer := NewSSHSignerFrom(mustSigner(t, priv))

	// Hand-build a MIXED v3-labelled bundle: prod entries are v3 (numeric id 301),
	// staging entries are already v4 (pubkey). sealTo* helpers give each envelope.
	sealV3 := func(v string) string {
		ct, err := crypto.SealMulti([]byte(v), []string{human.Recipient, g.Recipient}, 301, "K", 30)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(ct)
	}
	sealV4e := func(v, clusterRcpt string) string {
		ct, err := crypto.SealMultiV4([]byte(v), []string{human.Recipient, clusterRcpt}, human.Recipient, "K", 30)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(ct)
	}
	b := &SealedBundle{
		Kind: "SealedBundle", Version: BundleVersionV3, ProjectID: 301,
		Envs: map[string]EnvSection{
			"prod":    {Entries: map[string]string{"K": sealV3("prod-secret")}},              // v3
			"staging": {Entries: map[string]string{"K": sealV4e("stg-secret", s.Recipient)}}, // already v4
		},
	}
	path := filepath.Join(t.TempDir(), "bot.app.json")
	if err := writeBundle(path, b); err != nil {
		t.Fatal(err)
	}

	if _, err := MigrateBundleToV4(path, human.Identity, human.Recipient, clusters, envCluster, signer); err != nil {
		t.Fatalf("mixed migrate must succeed, got: %v", err)
	}
	got, _ := LoadBundle(path)
	if got.Version != BundleVersionV4 {
		t.Fatalf("version = %q, want v4", got.Version)
	}
	// prod (was v3) re-sealed to v4, decrypts with the example cluster key + pubkey.
	if pt, _, err := crypto.UnsealVerifiedByKey(got.EnvCiphertext("prod", "K"), []byte(g.Identity), human.Recipient); err != nil || string(pt) != "prod-secret" {
		t.Fatalf("prod/K after migrate: %q %v", pt, err)
	}
	// staging (was already v4) still decrypts to its value.
	if pt, _, err := crypto.UnsealVerifiedByKey(got.EnvCiphertext("staging", "K"), []byte(s.Identity), human.Recipient); err != nil || string(pt) != "stg-secret" {
		t.Fatalf("staging/K after migrate: %q %v", pt, err)
	}
}

// v4 canonical bytes bind to the pubkey: changing the pubkey (or any entry) changes
// the signed digest, so a v3 signature (bound to a numeric id) does NOT verify as v4.
func TestCanonicalSectionBytesV4_BindsPubkey(t *testing.T) {
	a, _ := crypto.GenerateRepoKey()
	b, _ := crypto.GenerateRepoKey()
	entries := map[string]string{"K": "ct"}
	if string(CanonicalSectionBytesV4(a.Recipient, "prod", entries)) == string(CanonicalSectionBytesV4(b.Recipient, "prod", entries)) {
		t.Fatal("different pubkeys must produce different canonical bytes")
	}
	// and different from the numeric v3 canonical (domain separation)
	if string(CanonicalSectionBytesV4(a.Recipient, "prod", entries)) == string(CanonicalSectionBytes(338, "prod", entries)) {
		t.Fatal("v4 canonical must be domain-separated from v3")
	}
}
