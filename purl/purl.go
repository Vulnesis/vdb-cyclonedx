// Package purl compares Package URLs that are spelled differently.
//
// One package has several spellings in real documents: the specification
// separates the parts of a namespace with a literal slash and escapes the "@"
// of an npm scope, but SBOMs exist with pkg:golang/github.com%2FBurntSushi%2Ftoml,
// with pkg:npm/@scope/name, and with pkg:npm/scope/name, whose "@" an older
// writer lost. Canonical and Base join the spellings of one package and nothing
// else: the type, every part of the name, its upper and lower case, and the
// version stay significant.
package purl

import (
	"net/url"
	"slices"
	"strings"
)

// Canonical is the one spelling of a Package URL, as the specification writes
// it: lower case type, literal slashes in the name, everything else that is not
// plain text escaped ("%40scope"). Qualifiers and subpath are kept as given. A
// string that is not a Package URL is returned unchanged.
//
// The version starts at the first "@" that does not open a name segment. It may
// hold slashes: a git tag can.
func Canonical(s string) string {
	typ, path, tail, ok := cut(s)
	if !ok {
		return s
	}
	name, version := path, ""
	if i := VersionAt(path); i >= 0 {
		name, version = path[:i], escape(unescape(path[i+1:]))
		if version != "" {
			version = "@" + version
		}
	}

	return "pkg:" + typ + "/" + canonicalName(typ, name) + version + tail
}

// Base is the canonical spelling without version, qualifiers and subpath: the
// key a statement about a package is stored and compared under. It is "" for a
// string that is not a Package URL, and Base(Base(s)) is Base(s).
//
// Unlike in Canonical, the version is what follows the last "@" of the last
// segment. For an odd one, such as the npm alias "foo@npm:bar@1.2" or the
// branch "repo@feature/x", less is cut, so that a statement about it does not
// widen to all of foo or repo.
func Base(s string) string {
	typ, path, _, ok := cut(strings.TrimSpace(s))
	if !ok {
		if t := strings.ToLower(strings.TrimSpace(s)); strings.HasPrefix(t, "pkg:") {
			return t
		}

		return ""
	}
	name, _ := splitVersion(path)

	return "pkg:" + typ + "/" + canonicalName(typ, name)
}

// Version is the version Base cuts off, as written, or "".
func Version(s string) string {
	_, path, _, ok := cut(strings.TrimSpace(s))
	if !ok {
		return ""
	}
	_, version := splitVersion(path)

	return version
}

// Spellings lists the ways a Package URL is found written, itself first, for a
// lookup in an index that has to name them. A caller that can read the
// candidates should compare Canonical or Base instead: that misses none.
func Spellings(s string) []string {
	out := []string{s}
	add := func(v string) {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	typ, path, tail, ok := cut(Canonical(s))
	if !ok {
		return out
	}
	name, version := path, ""
	if i := VersionAt(path); i >= 0 {
		name, version = path[:i], path[i:]
	}
	names := []string{name}
	if typ == "npm" && strings.HasPrefix(name, "%40") {
		names = append(names, "@"+name[3:], name[3:]) // the last one lost its "@"
	}
	// "+" and a few more are often left as they are.
	if plain := unescape(name); !strings.ContainsAny(plain, "@%?# ") {
		names = append(names, plain)
	}
	versions := []string{version}
	if v := unescape(version); !strings.ContainsAny(v, "%?# ") {
		versions = append(versions, v)
	}
	for _, n := range names {
		for _, v := range versions {
			add("pkg:" + typ + "/" + n + v + tail)
			add("pkg:" + typ + "/" + strings.ReplaceAll(n, "/", "%2F") + v + tail)
		}
	}

	return out
}

// VersionAt is where the version of a Package URL without qualifiers starts, at
// its "@", or -1. The "@" that opens a segment belongs to an npm scope.
func VersionAt(path string) int {
	for i := 1; i < len(path); i++ {
		if path[i] == '@' && path[i-1] != '/' {
			return i
		}
	}

	return -1
}

// cut separates the type, the name with its version, and the qualifiers with
// the subpath.
func cut(s string) (typ, path, tail string, ok bool) {
	if len(s) < 4 || !strings.EqualFold(s[:4], "pkg:") {
		return "", "", "", false
	}
	path = s[4:]
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path, tail = path[:i], path[i:]
	}
	typ, path, ok = strings.Cut(path, "/")

	return strings.ToLower(typ), path, tail, ok
}

func splitVersion(path string) (name, version string) {
	start := strings.LastIndex(path, "/") + 1
	// An "@" that starts the segment opens a scope only when an escaped name follows;
	// without one it is a bare version and the purl names no package.
	if at := strings.LastIndex(path, "@"); at >= start && (at > start || !encodedScope(path[at:])) {
		return path[:at], path[at+1:]
	}

	return path, ""
}

func canonicalName(typ, name string) string {
	segments := strings.Split(unescape(name), "/")
	// An npm package has a scope or no slash at all, so scope/name can only be
	// @scope/name.
	if typ == "npm" && len(segments) == 2 && segments[0] != "" && segments[1] != "" &&
		!strings.Contains(segments[0], "@") {
		segments[0] = "@" + segments[0]
	}
	for i, seg := range segments {
		segments[i] = escape(seg)
	}

	return strings.Join(segments, "/")
}

// escape writes a segment or a version as the specification does.
func escape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			c == '.', c == '-', c == '_', c == '~', c == ':':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}

	return b.String()
}

// unescape leaves a text with a broken escape as it is.
func unescape(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		return d
	}

	return s
}

// encodedScope reports whether s is an npm scope joined to its name by an
// escaped slash, as in "@scope%2Fname".
func encodedScope(s string) bool {
	i := strings.Index(strings.ToLower(s), "%2f")
	return i > 1 && i+3 < len(s)
}
