// Package buildinfo holds the sealdctl build version and a tiny version
// comparator, in a leaf package so any layer (client, doctor, broker tests) can
// read the version without importing package main (which would be an import
// cycle) and without pulling a semver dependency for what is always a plain
// vMAJOR.MINOR.PATCH tag.
//
// Version is "dev" for a plain `go build`/`go test` binary. The release build
// overwrites package main's `version`, which copies it here in an init() —
// goreleaser injects `-X main.version={{.Version}}`.
package buildinfo

import (
	"strconv"
	"strings"
)

// Version is the running sealdctl version, e.g. "v0.1.4" or "dev". Set from
// package main's ldflag-injected `version` at startup.
var Version = "dev"

// parse turns "vX.Y.Z" (leading v optional) into its three numeric components.
// ok=false for anything that is not exactly three non-negative integers — a dev
// build, a snapshot suffix, empty, or garbage — which every caller treats as
// "unknown, do nothing".
func parse(s string) (maj, min, pat int, ok bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	out := [3]int{}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return 0, 0, 0, false
		}
		out[i] = n
	}
	return out[0], out[1], out[2], true
}

// ParseOK reports whether s is a usable vMAJOR.MINOR.PATCH version.
func ParseOK(s string) bool {
	_, _, _, ok := parse(s)
	return ok
}

// Compare orders two versions: -1 if a<b, 0 if equal, +1 if a>b. An unparseable
// operand compares as 0 (callers should gate on ParseOK/Older, which fail open).
func Compare(a, b string) int {
	am, an, ap, aok := parse(a)
	bm, bn, bp, bok := parse(b)
	if !aok || !bok {
		return 0
	}
	for _, d := range [][2]int{{am, bm}, {an, bn}, {ap, bp}} {
		switch {
		case d[0] < d[1]:
			return -1
		case d[0] > d[1]:
			return 1
		}
	}
	return 0
}

// Older reports whether `have` is STRICTLY older than `want`. It fails OPEN: if
// either version is unparseable (a dev build, an absent floor) the answer is
// false, so the notify never nags a local build and the gate never locks out an
// unknown version.
func Older(have, want string) bool {
	if !ParseOK(have) || !ParseOK(want) {
		return false
	}
	return Compare(have, want) < 0
}
