package client

import (
	"fmt"

	"github.com/dawnbreather/gitseal/internal/buildinfo"
)

// clientDownloadURL is shown in the update nudge so a developer knows where to go.
const clientDownloadURL = "https://github.com/DawnBreather/gitseal/releases/latest"

// FetchClientVersions returns the broker-advertised (latest, min) client versions
// from the public registry snapshot (cached like any snapshot read, so it works
// offline after a prime). Both are empty when the broker advertises neither — the
// version-awareness feature is dormant, which is NOT an error.
func FetchClientVersions(brokerURL, cachePath string) (latest, min string, err error) {
	snap, err := loadSnapshot(brokerURL, cachePath)
	if err != nil {
		return "", "", err
	}
	return snap.LatestClientVersion, snap.MinClientVersion, nil
}

// UpdateNotice renders the L1 advisory shown by `doctor`: a one-line nudge when
// the running build is STRICTLY older than the broker-advertised latest. It is
// silent (returns "") when up to date, when either version is unparseable (a dev
// build, or the broker advertises nothing) — so it never nags a local build and
// never fires on a broker that has not opted in. Advisory only; never fatal.
func UpdateNotice(current, latest string) string {
	if !buildinfo.Older(current, latest) {
		return ""
	}
	return fmt.Sprintf("update available: %s -> %s (download: %s)", current, latest, clientDownloadURL)
}
