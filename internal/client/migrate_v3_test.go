package client

import (
	"crypto/ed25519"
	"testing"

	"golang.org/x/crypto/ssh"
)

// mustSigner builds an ssh.Signer from an ed25519 private key for tests. Shared by
// the migration test suites (migrate_v4_test.go, migrate_envrecip_test.go).
//
// The MigrateBundleToV3 tests that used to live here were removed with the
// v2→v3 migration itself (the fleet is 100% v4; migrate-v4 reads v2/v3 directly),
// leaving only this shared helper.
func mustSigner(t *testing.T, priv ed25519.PrivateKey) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
