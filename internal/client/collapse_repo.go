package client

import (
	"fmt"
	"os"
	"path/filepath"
)

// CollapseRepoConfigToV4 rewrites <root>/.seald/repo.yaml to the v4 canonical
// shape — `recipient:` only (plus an optional `min_access_level:` if the repo set
// one) — dropping the legacy self-contained topology (project_id / clusters /
// env_cluster / env_min_level).
//
// WHY THIS IS HALF OF "migrate to v4", NOT A COSMETIC TIDY-UP: ResolveRepoConfig
// SHORT-CIRCUITS (never fetches the registry snapshot) when repo.yaml is
// self-contained (project_id + clusters + env_cluster all present), so it leaves
// EnvRecipient empty. seal/reseal then refuse ("no per-env recipients …"). Only
// after the file is collapsed does ResolveRepoConfig fall through to the snapshot
// and fill EnvRecipient — which is what lets a subsequent seal/reseal emit v4.
// migrate-v4 re-seals the BUNDLES to v4; this collapses the CONFIG so the repo is
// actually usable afterward. Doing one without the other leaves the repo stuck.
//
// Fail-closed: a repo.yaml with no recipient is refused (collapsing it would write
// a recipient-less, useless file). Idempotent: an already-collapsed file round-
// trips unchanged. The output matches what `admin onboard` writes for a fresh v4
// repo, so all v4 repo.yaml files — fresh or migrated — are byte-shape-identical.
func CollapseRepoConfigToV4(root string) error {
	path := filepath.Join(root, ".seald", "repo.yaml")
	rc, err := LoadRepoConfigFromFile(path)
	if err != nil {
		return err
	}
	if rc.Recipient == "" {
		return fmt.Errorf("collapse: %s has no recipient — refusing to write a recipient-less v4 repo.yaml", path)
	}

	// Canonical v4 form (same as onboard.go): a header comment, `recipient:`, and
	// `min_access_level:` only if the repo pinned one. Everything else lives in the
	// broker registry now.
	out := "# gitseal repo config. The recipient is the project's PUBLIC key and its\n" +
		"# SOLE identity; the per-env topology lives in the broker registry\n" +
		"# (projects.json), fetched as a cached snapshot — nothing else belongs here.\n" +
		fmt.Sprintf("recipient: %s\n", rc.Recipient)
	if rc.MinAccessLevel > 0 {
		out += fmt.Sprintf("min_access_level: %d\n", rc.MinAccessLevel)
	}

	if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
		return fmt.Errorf("collapse: write %s: %w", path, err)
	}
	return nil
}
