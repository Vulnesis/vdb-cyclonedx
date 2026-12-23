package purl

import (
	"slices"
	"testing"
)

func TestSpellingsOfOnePackage(t *testing.T) {
	for want, spellings := range map[string][]string{
		"pkg:golang/github.com/BurntSushi/toml": {
			"pkg:golang/github.com/BurntSushi/toml@v1.6.0", "pkg:golang/github.com%2FBurntSushi%2Ftoml@v1.6.0",
			"pkg:golang/github.com%2fBurntSushi/toml", "pkg:GOLANG/github.com/BurntSushi/toml?type=module#sub",
		},
		"pkg:npm/%40babel/core": {
			"pkg:npm/@babel/core", "pkg:npm/@babel/core@7.0.0", "pkg:npm/%40babel/core@7.0.0", "pkg:npm/@babel%2Fcore",
			"pkg:npm/@babel%2Fcore@7.0.0", "pkg:npm/%40babel%2Fcore@7.0.0", "pkg:npm/babel/core", "pkg:npm/babel%2Fcore@7.0.0",
			" pkg:npm/%40babel/core ",
		},
		"pkg:composer/symfony/http-kernel": {"pkg:composer/symfony%2Fhttp-kernel@6", "pkg:composer/symfony/http-kernel"},
		"pkg:deb/debian/libstdc%2B%2B6":    {"pkg:deb/debian/libstdc++6@12?arch=amd64", "pkg:deb/debian%2Flibstdc%2b%2b6"},
		"pkg:npm/lodash":                   {"pkg:npm/lodash@4", "pkg:NPM/lodash"},
	} {
		for _, s := range spellings {
			if got := Base(s); got != want {
				t.Errorf("Base(%q) = %q, want %q", s, got, want)
			}
		}
	}
}

// Every one of these is another package than its neighbour.
func TestNearMissesStayApart(t *testing.T) {
	for name, pair := range map[string][2]string{
		"another scope":                 {"pkg:npm/%40a%2Fname", "pkg:npm/@b/name"},
		"another scope, no version":     {"pkg:npm/@a%2Fname", "pkg:npm/@b%2Fname"},
		"a scope is not a plain name":   {"pkg:npm/%40babel/core", "pkg:npm/core"},
		"a dash is not a slash":         {"pkg:npm/%40babel/core", "pkg:npm/babel-core"},
		"another host":                  {"pkg:golang/github.com%2Fa%2Fb", "pkg:golang/gitlab.com/a/b"},
		"a longer name":                 {"pkg:golang/github.com%2Fa%2Fb", "pkg:golang/github.com/a/bc"},
		"a module below":                {"pkg:golang/github.com%2Fa%2Fb", "pkg:golang/github.com/a/b/v2"},
		"upper and lower case":          {"pkg:golang/github.com%2FA%2Fb", "pkg:golang/github.com/a/b"},
		"another type":                  {"pkg:npm/lodash", "pkg:pypi/lodash"},
		"a type with the same packages": {"pkg:docker/library/nginx", "pkg:oci/library/nginx"},
		"an escaped percent sign":       {"pkg:npm/%2540a/b", "pkg:npm/%40a/b"},
		"an @ in a name":                {"pkg:generic/a%40b", "pkg:generic/a@b"},
		"an npm alias":                  {"pkg:npm/foo@npm:bar@1.2", "pkg:npm/foo"},
		"an npm alias of a scoped name": {"pkg:npm/foo@npm:@s/bar@1.2", "pkg:npm/foo"},
		"a branch with a slash":         {"pkg:github/o/r@feature/x", "pkg:github/o/r"},
		"a scope only npm has":          {"pkg:composer/symfony/console", "pkg:composer/%40symfony/console"},
		"no name":                       {"pkg:npm/", "pkg:npm/a"},
	} {
		if a, b := Base(pair[0]), Base(pair[1]); a == b {
			t.Errorf("%s: %q and %q have the base %q", name, pair[0], pair[1], a)
		}
		if a, b := Canonical(pair[0]), Canonical(pair[1]); a == b {
			t.Errorf("%s: %q and %q are both %q", name, pair[0], pair[1], a)
		}
	}
}

func TestCanonicalKeepsVersionQualifiersAndSubpath(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:npm/@a%2Fb@1.0.0":                               "pkg:npm/%40a/b@1.0.0",
		"pkg:github/o%2Fr@release/1.0":                       "pkg:github/o/r@release%2F1.0",
		"pkg:github/o/r@release%2F1.0":                       "pkg:github/o/r@release%2F1.0",
		"pkg:deb/debian/x@1.0+dfsg?arch=amd64#y":             "pkg:deb/debian/x@1.0%2Bdfsg?arch=amd64#y",
		"pkg:oci/app@sha256%3Aab?repository_url=ghcr.io%2Fa": "pkg:oci/app@sha256:ab?repository_url=ghcr.io%2Fa",
		"cpe:2.3:a:x%2Fy":                                    "cpe:2.3:a:x%2Fy",
		"pkg:npm":                                            "pkg:npm",
		"":                                                   "",
	} {
		if got := Canonical(in); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", in, got, want)
		}
	}
}

// A stored base is read back as a Package URL.
func TestCanonicalAndBaseAreStable(t *testing.T) {
	for _, s := range []string{
		"pkg:npm/@a%2Fb@1", "pkg:npm/a/b", "pkg:npm/foo@npm:bar@1.2", "pkg:npm/foo@npm:@s/bar@1.2", "pkg:github/o/r@feature/x",
		"pkg:generic/a%40b", "pkg:generic/a%2540b", "pkg:npm/a%zz@1", "pkg:npm//%2F@", "pkg:npm/a/b/c", "pkg:npm", "pkg:", "pkg:npm/",
		"%", "@pkg:x/y", "pkg:deb/debian/a++@1:2.0~rc1", "pkg:npm/@/x", "pkg:npm/@@a/b",
	} {
		if b := Base(s); Base(b) != b {
			t.Errorf("Base(%q) = %q, and its base is %q", s, b, Base(b))
		}
		if c := Canonical(s); Canonical(c) != c {
			t.Errorf("Canonical(%q) = %q, then %q", s, c, Canonical(c))
		}
	}
}

func TestVersion(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:npm/@a%2Fb": "", "pkg:npm/@a%2Fb@1.0": "1.0", "pkg:npm/@a/b": "", "pkg:npm/a@1.0?x=y@z": "1.0",
		"pkg:deb/debian/x@1%2B2": "1%2B2", "a@1": "", "pkg:npm/foo@npm:bar@1.2": "1.2",
	} {
		if got := Version(in); got != want {
			t.Errorf("Version(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSpellingsForALookup(t *testing.T) {
	for in, want := range map[string][]string{
		"pkg:golang/github.com/BurntSushi/toml@v1.4.0": {"pkg:golang/github.com%2FBurntSushi%2Ftoml@v1.4.0"},
		"pkg:npm/%40s/n@1.0.0": {
			"pkg:npm/@s/n@1.0.0", "pkg:npm/@s%2Fn@1.0.0", "pkg:npm/%40s%2Fn@1.0.0", "pkg:npm/s/n@1.0.0", "pkg:npm/s%2Fn@1.0.0",
		},
		"pkg:deb/debian/a%2B%2B@1%2B2?arch=x/y": {"pkg:deb/debian/a++@1+2?arch=x/y", "pkg:deb/debian%2Fa++@1+2?arch=x/y"},
		"not a purl":                            {},
	} {
		got := Spellings(in)
		if got[0] != in {
			t.Errorf("%s: the first is %s", in, got[0])
		}
		for _, w := range want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: %s is missing from %v", in, w, got)
			}
		}
		for _, g := range got {
			if Canonical(g) != Canonical(in) {
				t.Errorf("%s and %s are not one Package URL", in, g)
			}
		}
	}
}
