package buildinfo

import "testing"

// Compare is the tiny semver-ish comparator the version-awareness feature keys on
// (fleet tags are plain vMAJOR.MINOR.PATCH). It must total-order real versions and
// signal "unknown" for a dev/garbage version so the notify + gate paths can treat
// an unparseable version as "never nag / never lock out".
func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int // -1 a<b, 0 a==b, +1 a>b
	}{
		{"v0.1.3", "v0.1.4", -1},
		{"v0.1.4", "v0.1.3", 1},
		{"v0.1.4", "v0.1.4", 0},
		{"v0.2.0", "v0.1.9", 1},  // minor beats patch
		{"v1.0.0", "v0.9.9", 1},  // major beats minor
		{"v0.1.10", "v0.1.9", 1}, // numeric, not lexical (10 > 9)
		{"0.1.4", "v0.1.4", 0},   // leading v optional on either side
		{"v0.1.4", "0.1.4", 0},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// ParseOK reports whether a version string is a usable vX.Y.Z. dev / empty /
// garbage must be false — that is the signal to skip the notify + gate.
func TestParseOK(t *testing.T) {
	ok := []string{"v0.1.4", "0.1.4", "v1.2.3", "v10.20.30"}
	bad := []string{"dev", "", "v0.1", "0.1.4-snapshot", "vX.Y.Z", "v0.1.4.5", "latest"}
	for _, s := range ok {
		if !ParseOK(s) {
			t.Errorf("ParseOK(%q) = false, want true", s)
		}
	}
	for _, s := range bad {
		if ParseOK(s) {
			t.Errorf("ParseOK(%q) = true, want false", s)
		}
	}
}

// Older is the ergonomic wrapper the notify + gate use: "is `have` strictly older
// than `want`?" It must be FALSE whenever either side is unparseable (never nag a
// dev build, never lock out an unknown version) — fail OPEN on ambiguity.
func TestOlder(t *testing.T) {
	if !Older("v0.1.3", "v0.1.4") {
		t.Error("v0.1.3 is older than v0.1.4")
	}
	if Older("v0.1.4", "v0.1.4") {
		t.Error("equal is not older")
	}
	if Older("v0.1.5", "v0.1.4") {
		t.Error("newer is not older")
	}
	// unparseable either side → not older (fail open)
	for _, p := range [][2]string{{"dev", "v0.1.4"}, {"v0.1.4", "dev"}, {"dev", "dev"}, {"", "v0.1.4"}} {
		if Older(p[0], p[1]) {
			t.Errorf("Older(%q,%q) must be false (unparseable fails open)", p[0], p[1])
		}
	}
}

// Version defaults to "dev" for a `go build` / `go test` binary (no ldflags).
func TestVersionDefault(t *testing.T) {
	if Version != "dev" {
		t.Errorf("Version = %q, want \"dev\" in a plain test build", Version)
	}
}
