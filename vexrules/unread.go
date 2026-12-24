package vexrules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// A statement without products is about the vulnerability everywhere. The same
// holds, by accident, for one whose products are in a field this package does
// not read ("product", "prodcuts"). The two are told apart by the fields nobody
// defined: when one of them looks like it holds the products, the statement is
// limited to something unread, and it must match nothing.

// fields are the field names a format defines, lowercased. encoding/json reads
// a name whatever its case, so the comparison ignores it too.
type fields map[string]bool

func fieldSet(names string) fields {
	out := fields{}
	for _, n := range strings.Fields(names) {
		out[n] = true
	}
	return out
}

var (
	openVEXDocumentFields  = fieldSet("@context @id author role timestamp last_updated version tooling statements")
	openVEXStatementFields = fieldSet("@id version vulnerability timestamp last_updated products status supplier status_notes justification impact_statement action_statement action_statement_timestamp")
	openVEXProductFields   = fieldSet("@id identifiers hashes versions subcomponents supplier")
	cdxVulnerabilityFields = fieldSet("bom-ref id source references ratings cwes description detail recommendation workaround proofofconcept advisories created published updated rejected credits tools analysis affects properties")
)

// unread returns the undefined fields of object that look like want, the
// field that is missing: a name with one of stems in it, a name at most two
// letters away from want, or, with purls, a value that holds a purl. A field
// without a value is no reason for anything.
func (known fields) unread(object map[string]json.RawMessage, want string, purls bool, stems ...string) []string {
	var out []string
	for name, value := range object {
		if known[strings.ToLower(name)] || isEmptyJSON(value) {
			continue
		}
		plain := lettersOnly(name)
		like := distanceWithin(plain, want, 2) || purls && bytes.Contains(value, []byte(`"pkg:`))
		for _, stem := range stems {
			like = like || strings.Contains(plain, stem)
		}
		if like {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (known fields) unreadProducts(object map[string]json.RawMessage, want string) []string {
	return known.unread(object, want, true, "product", "component", "package", "purl", "affect")
}

// unreadNames puts unread fields in words for UnmatchedProducts.
func unreadNames(names []string, where string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, fmt.Sprintf("unknown field %q of %s", n, where))
	}
	return out
}

func isEmptyJSON(value json.RawMessage) bool {
	switch string(bytes.TrimSpace(value)) {
	case "null", `""`, "[]", "{}", "false":
		return true
	}
	return false
}

func lettersOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 'a' || r > 'z' {
			return -1
		}
		return r
	}, strings.ToLower(s))
}

// distanceWithin reports whether at most limit letters must be added, removed
// or replaced to turn a into b.
func distanceWithin(a, b string, limit int) bool {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := 1; i <= len(a); i++ {
		diagonal := row[0]
		row[0] = i
		for j := 1; j <= len(b); j++ {
			cost := diagonal
			if a[i-1] != b[j-1] {
				cost++
			}
			diagonal = row[j]
			row[j] = min(cost, row[j]+1, row[j-1]+1)
		}
	}
	return row[len(b)] <= limit
}

// objects reads a list of objects field by field. The typed read of the same
// bytes succeeded before, so an error only means there is nothing to report.
func objects(list json.RawMessage) []map[string]json.RawMessage {
	var out []map[string]json.RawMessage
	_ = json.Unmarshal(list, &out)
	return out
}

func field(object map[string]json.RawMessage, name string) json.RawMessage {
	if v, ok := object[name]; ok {
		return v
	}
	for k, v := range object {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// markUnreadOpenVEX fills UnreadProducts, and names the unread subcomponents
// of a product as unmatched.
func markUnreadOpenVEX(doc *Document, data []byte) {
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(data, &raw)
	shared := unreadNames(openVEXDocumentFields.unreadProducts(raw, "products"), "the document")
	statements := objects(field(raw, "statements"))
	for i := range doc.Statements {
		st := &doc.Statements[i]
		if st.Index >= len(statements) {
			return
		}
		rs := statements[st.Index]
		if len(st.Products) == 0 {
			st.UnreadProducts = append(unreadNames(openVEXStatementFields.unreadProducts(rs, "products"), "statement "+st.Ref), shared...)
			continue
		}
		products := objects(field(rs, "products"))
		for pi := range st.Products {
			p := &st.Products[pi]
			if pi >= len(products) || len(p.Subcomponents)+len(p.UnmatchedSubcomponents) > 0 {
				continue
			}
			p.UnmatchedSubcomponents = append(p.UnmatchedSubcomponents,
				unreadNames(openVEXProductFields.unread(products[pi], "subcomponents", false, "component"), "product "+firstNonEmpty(p.ID, p.Purl, "without a name"))...)
		}
	}
}

// markUnreadCycloneDX fills UnreadProducts.
func markUnreadCycloneDX(doc *Document, data []byte) {
	var vulns []map[string]json.RawMessage
	for i := range doc.Statements {
		st := &doc.Statements[i]
		if len(st.Products) > 0 {
			continue
		}
		if vulns == nil {
			var raw map[string]json.RawMessage
			_ = json.Unmarshal(data, &raw)
			vulns = objects(field(raw, "vulnerabilities"))
		}
		if st.Index < len(vulns) {
			st.UnreadProducts = unreadNames(cdxVulnerabilityFields.unreadProducts(vulns[st.Index], "affects"), "statement "+st.Ref)
		}
	}
}
