package vexrules

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// A statement that names a product limits itself to that product. When the
// name carries no purl a finding can be compared with (a hash, a CPE, a bom-ref
// nothing defines, a malformed purl), the statement is about something this
// package cannot identify. It must then match nothing. It must never fall back
// to a wider claim, such as the whole product or every product of the
// vulnerability. UnmatchedProducts tells the caller which names were left out,
// so the user hears about them.

// purlTarget returns the version-less purl a rule can anchor on, or "" when
// purl does not name a package: it is not a purl, or it has no type or no name
// ("pkg:npm", "pkg:npm/", "pkg:npm/@1.0.0").
func purlTarget(purl string) string {
	base := PurlBase(purl)
	typ, name, ok := strings.Cut(strings.TrimPrefix(base, "pkg:"), "/")
	if !ok || typ == "" || name == "" || strings.HasSuffix(name, "/") {
		return ""
	}
	return base
}

// productTargets splits what one product of a statement names into the
// version-less purls a rule can anchor on and the names that have none. A
// product that names subcomponents is about those subcomponents only.
func productTargets(p Product) (bases, unmatched []string) {
	names := p.Subcomponents
	unmatched = append(unmatched, p.UnmatchedSubcomponents...)
	if len(names) == 0 && len(unmatched) == 0 {
		if base := purlTarget(p.Purl); base != "" {
			return []string{base}, nil
		}
		return nil, []string{firstNonEmpty(p.ID, p.Purl)}
	}
	for _, n := range names {
		if base := purlTarget(n); base != "" {
			bases = append(bases, base)
		} else {
			unmatched = append(unmatched, n)
		}
	}
	return bases, unmatched
}

// UnmatchedProducts lists the products and subcomponents s names that have no
// usable purl. StatementRules makes no rule for them, so no finding can ever
// match them. It is empty for a statement that names no product at all, which
// is about the vulnerability as a whole. For one whose products are in an
// unknown field it names that field. Each name appears once.
func UnmatchedProducts(s Statement) []string {
	var out []string
	out = append(out, s.UnreadProducts...)
	seen := map[string]bool{}
	for i, p := range s.Products {
		_, unmatched := productTargets(p)
		for _, u := range unmatched {
			if u == "" {
				u = fmt.Sprintf("unnamed product %d of statement %s", i+1, firstNonEmpty(s.Ref, "without a reference"))
			}
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	return out
}

// productName is how a document names a product that may have no @id: its
// other identifiers, then its hashes.
func productName(id string, identifiers map[string]string, rawHashes json.RawMessage) string {
	if id != "" {
		return id
	}
	// Hashes only name the product here, so a malformed value is no reason to
	// refuse the document.
	var hashes map[string]string
	_ = json.Unmarshal(rawHashes, &hashes)
	for _, m := range []map[string]string{identifiers, hashes} {
		keys := make([]string, 0, len(m))
		for k, v := range m {
			if v != "" {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			sort.Strings(keys)
			return keys[0] + ":" + m[keys[0]]
		}
	}
	return ""
}
