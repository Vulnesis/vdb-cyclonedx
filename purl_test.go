package cyclonedx

import "testing"

func TestParsePurl(t *testing.T) {
	cases := []struct {
		purl                       string
		wantEco, wantName, wantVer string
	}{
		{"pkg:golang/github.com%2Fcloudflare%2Fcircl@1.6.3", "golang", "github.com/cloudflare/circl", "1.6.3"},
		{"pkg:npm/%40scope%2Fpkg@1.0.0", "npm", "@scope/pkg", "1.0.0"},
		{"pkg:github-actions/actions%2Fcheckout@v5", "github-actions", "actions/checkout", "v5"},
		{"pkg:npm/lodash@4.17.21", "npm", "lodash", "4.17.21"},
		{"pkg:pypi/django@4.2?extension=tar.gz", "pypi", "django", "4.2"}, // qualifiers dropped
		{"pkg:cargo/serde@1.0.0#sub/path", "cargo", "serde", "1.0.0"},     // subpath dropped
		{"pkg:docker/library%2Fnginx@1.25", "docker", "library/nginx", "1.25"},
		{"not-a-purl", "", "", ""},
		{"pkg:", "", "", ""},
		// No type/name separator: only the (unescaped) version survives, and
		// the bare segment must not be read as an ecosystem.
		{"pkg:foo@1%2E0", "", "", "1.0"},
		{"pkg:foo", "", "", ""},
		// An '@' at index 0 after the scheme is still the version separator.
		{"pkg:@2.0", "", "", "2.0"},
		{"pkg:npm/@3.1", "npm", "", "3.1"},
		// Subpath and qualifier both present: each is stripped before the version split.
		{"pkg:npm/lodash@4.17.21?extension=tar.gz#sub/path", "npm", "lodash", "4.17.21"},
		{"pkg:unknowntype/foo@1.0.0", "unknowntype", "foo", "1.0.0"},
	}
	for _, c := range cases {
		eco, name, ver := ParsePurl(c.purl)
		if eco != c.wantEco || name != c.wantName || ver != c.wantVer {
			t.Errorf("ParsePurl(%q) = (%q,%q,%q), want (%q,%q,%q)",
				c.purl, eco, name, ver, c.wantEco, c.wantName, c.wantVer)
		}
	}
}

// The "@" of an npm scope is not the version separator.
func TestParsePurl_LiteralScope(t *testing.T) {
	for in, want := range map[string][3]string{
		"pkg:npm/@babel/core":              {"npm", "@babel/core", ""},
		"pkg:npm/@babel%2Fcore":            {"npm", "@babel/core", ""},
		"pkg:npm/@babel%2fcore":            {"npm", "@babel/core", ""},
		"pkg:npm/%40babel/core":            {"npm", "@babel/core", ""},
		"pkg:npm/%40babel%2Fcore":          {"npm", "@babel/core", ""},
		"pkg:npm/@babel/core@7.0.0":        {"npm", "@babel/core", "7.0.0"},
		"pkg:npm/@babel%2Fcore@7.0.0":      {"npm", "@babel/core", "7.0.0"},
		"pkg:npm/%40babel/core@7.0.0":      {"npm", "@babel/core", "7.0.0"},
		"pkg:npm/@babel/core?arch=x#lib":   {"npm", "@babel/core", ""},
		"pkg:github/o/r@release/1.0":       {"github", "o/r", "release/1.0"},
		"pkg:golang/github.com%2Fa%2Fb@v1": {"golang", "github.com/a/b", "v1"},
		"pkg:npm/lodash":                   {"npm", "lodash", ""},
		"pkg:npm/@3.1":                     {"npm", "", "3.1"},
	} {
		eco, name, version := ParsePurl(in)
		if got := [3]string{eco, name, version}; got != want {
			t.Errorf("ParsePurl(%q) = %q, want %q", in, got, want)
		}
	}
}
