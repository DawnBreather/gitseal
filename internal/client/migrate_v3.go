package client

// MigrateResult reports what a bundle migration did to one file. It is shared by
// the surviving migrations: MigrateBundleToV4 (migrate_v4.go) and
// ReSealToEnvRecipients (migrate_envrecip.go).
//
// The v2→v3 migration (`migrate-v3` / MigrateBundleToV3) was removed once the
// fleet reached 100% v4: v3 is a deprecated format the tool no longer emits, and
// migrate-v4 reads a v2 or v3 bundle directly, so the v2→v3 intermediate hop had
// no remaining callers. Only this result type survives here.
type MigrateResult struct {
	Fingerprint string   // the signer's SSH fingerprint (who signed the sections)
	EnvsSigned  []string // env names that were (re-)signed, sorted
	FromVersion string   // the bundle's version before migration
}
