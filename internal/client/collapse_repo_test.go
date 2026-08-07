package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CollapseRepoConfigToV4 rewrites a legacy self-contained .seald/repo.yaml
// (project_id + clusters + env_cluster) down to the v4 canonical shape:
// `recipient:` only. This is the SECOND half of "migrate to v4" — migrate-v4
// re-seals the bundles, and this collapses repo.yaml so ResolveRepoConfig stops
// short-circuiting and fills EnvRecipient from the registry snapshot, which is
// what makes a subsequent `seal`/`reseal` work (it was refused before because a
// legacy repo.yaml never populated EnvRecipient).
func TestCollapseRepoConfigToV4(t *testing.T) {
	dir := t.TempDir()
	seald := filepath.Join(dir, ".seald")
	if err := os.MkdirAll(seald, 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := `project_id: 301
recipient: age1recipientpubkeyxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
env_cluster:
  prod: example
  staging: staging
clusters:
  example: age1clusterprod
  staging: age1clusterstaging
`
	path := filepath.Join(seald, "repo.yaml")
	if err := os.WriteFile(path, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := CollapseRepoConfigToV4(dir); err != nil {
		t.Fatalf("CollapseRepoConfigToV4: %v", err)
	}

	// The recipient is preserved; the legacy topology fields are GONE.
	rc, err := LoadRepoConfig(dir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if rc.Recipient != "age1recipientpubkeyxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" {
		t.Fatalf("recipient not preserved: %q", rc.Recipient)
	}
	if rc.ProjectID != 0 || len(rc.Clusters) != 0 || len(rc.EnvCluster) != 0 {
		t.Fatalf("legacy fields not dropped: pid=%d clusters=%v env_cluster=%v", rc.ProjectID, rc.Clusters, rc.EnvCluster)
	}

	// And on disk the file is the canonical collapsed form — no project_id/clusters text.
	raw := readFile(t, path)
	for _, forbidden := range []string{"project_id", "clusters", "env_cluster"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("collapsed repo.yaml must not contain %q:\n%s", forbidden, raw)
		}
	}
	if !strings.Contains(raw, "recipient: age1recipientpubkeyxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") {
		t.Fatalf("collapsed repo.yaml missing recipient line:\n%s", raw)
	}
}

// A repo.yaml that carries a scalar min_access_level keeps it (it is a v4-valid
// optional field), but nothing else survives.
func TestCollapseRepoConfigToV4_PreservesMinLevel(t *testing.T) {
	dir := t.TempDir()
	seald := filepath.Join(dir, ".seald")
	os.MkdirAll(seald, 0o755)
	legacy := `project_id: 58
recipient: age1keepme
min_access_level: 40
clusters:
  c: age1c
env_cluster:
  prod: c
`
	path := filepath.Join(seald, "repo.yaml")
	os.WriteFile(path, []byte(legacy), 0o644)

	if err := CollapseRepoConfigToV4(dir); err != nil {
		t.Fatalf("collapse: %v", err)
	}
	rc, err := LoadRepoConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rc.Recipient != "age1keepme" || rc.MinAccessLevel != 40 {
		t.Fatalf("recipient/min_access_level not preserved: %+v", rc)
	}
	if rc.ProjectID != 0 || len(rc.Clusters) != 0 {
		t.Fatalf("legacy fields survived: %+v", rc)
	}
}

// Already-collapsed (v4 recipient-only) repo.yaml is a no-op — idempotent, and it
// must NOT error or lose the recipient.
func TestCollapseRepoConfigToV4_Idempotent(t *testing.T) {
	dir := t.TempDir()
	seald := filepath.Join(dir, ".seald")
	os.MkdirAll(seald, 0o755)
	path := filepath.Join(seald, "repo.yaml")
	os.WriteFile(path, []byte("recipient: age1alreadyv4\n"), 0o644)

	if err := CollapseRepoConfigToV4(dir); err != nil {
		t.Fatalf("collapse (idempotent): %v", err)
	}
	rc, err := LoadRepoConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rc.Recipient != "age1alreadyv4" {
		t.Fatalf("recipient lost on idempotent collapse: %q", rc.Recipient)
	}
}

// A repo.yaml with no recipient cannot be collapsed (it would produce a useless
// file) — fail closed rather than write an empty recipient.
func TestCollapseRepoConfigToV4_NoRecipientFails(t *testing.T) {
	dir := t.TempDir()
	seald := filepath.Join(dir, ".seald")
	os.MkdirAll(seald, 0o755)
	os.WriteFile(filepath.Join(seald, "repo.yaml"), []byte("project_id: 1\nclusters:\n  c: age1c\n"), 0o644)

	if err := CollapseRepoConfigToV4(dir); err == nil {
		t.Fatal("collapse must refuse a repo.yaml with no recipient")
	}
}
