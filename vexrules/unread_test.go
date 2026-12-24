package vexrules

import (
	"reflect"
	"slices"
	"testing"
)

// A statement whose products are in a field nobody defined is not about every
// product. It creates no rule, and the caller hears which field it was.
func TestUnreadProductsNeverWiden(t *testing.T) {
	const list = `[{"@id": "pkg:npm/a@1.0.0"}]`
	const affects = `[{"ref": "pkg:npm/a@1.0.0"}]`
	unknown := func(name, where string) []string { return []string{`unknown field "` + name + `" of ` + where} }
	cases := []struct {
		name      string
		doc       string
		bases     []string
		unmatched []string
	}{
		// About the vulnerability as a whole: nothing hints at a product.
		{"openvex none", ovexDoc(``), []string{""}, nil},
		{"openvex null", ovexDoc(`, "products": null`), []string{""}, nil},
		{"openvex every defined field", ovexDoc(`, "version": 1, "last_updated": "2026-10-01T00:00:00Z", "supplier": "acme", "status_notes": "in pkg:npm/a",
			"impact_statement": "i", "action_statement": "", "action_statement_timestamp": ""`), []string{""}, nil},
		{"openvex a field about something else", ovexDoc(`, "x-ticket": "SEC-1", "action": "none", "fixed_version": "2"`), []string{""}, nil},
		{"openvex a defined field in capitals", ovexDoc(`, "Status_Notes": "pkg:npm/a is not used"`), []string{""}, nil},
		{"openvex three letters away", ovexDoc(`, "prots": "a"`), []string{""}, nil},
		{"openvex an unknown field without a value", ovexDoc(`, "affected_products": null, "component": "", "packages": [], "purls": {}`), []string{""}, nil},
		{"cyclonedx none", cdxDoc(``, ``), []string{""}, nil},
		{"cyclonedx null", cdxDoc(``, `, "affects": null`), []string{""}, nil},
		{"cyclonedx every defined field", cdxDoc(``, `, "bom-ref": "v1", "source": {"name": "s"}, "references": [], "ratings": [{"score": 1}], "cwes": [79],
			"description": "d", "detail": "d", "recommendation": "r", "workaround": "w", "proofOfConcept": {"environment": "e"}, "advisories": [{"url": "u"}],
			"created": "c", "published": "p", "updated": "", "rejected": "r", "credits": {"individuals": []}, "tools": [{"name": "t"}], "properties": []`), []string{""}, nil},

		// The products are there, in a field that is not read.
		{"openvex singular", ovexDoc(`, "product": ` + list), []string{}, unknown("product", "statement s1")},
		{"openvex misspelled", ovexDoc(`, "prodcuts": ` + list), []string{}, unknown("prodcuts", "statement s1")},
		{"openvex misspelled, not a list", ovexDoc(`, "poducts": "a"`), []string{}, unknown("poducts", "statement s1")},
		{"openvex empty next to unknown", ovexDoc(`, "products": [], "affected_products": ["a"]`), []string{}, unknown("affected_products", "statement s1")},
		{"openvex null next to unknown", ovexDoc(`, "products": null, "Packages": ["a"]`), []string{}, unknown("Packages", "statement s1")},
		{"openvex a purl in any field", ovexDoc(`, "scope": ["pkg:npm/a"]`), []string{}, unknown("scope", "statement s1")},
		{"openvex the field of cyclonedx", ovexDoc(`, "affects": ` + affects), []string{}, unknown("affects", "statement s1")},
		{"openvex subcomponents of the statement", ovexDoc(`, "subcomponents": ` + list), []string{}, unknown("subcomponents", "statement s1")},
		{"openvex two fields", ovexDoc(`, "purl": "a", "component": "b"`), []string{},
			append(unknown("component", "statement s1"), unknown("purl", "statement s1")...)},
		{"openvex products of the document", `{"@context": "https://openvex.dev/ns/v0.2.0", "products": ` + list + `, "statements": [
			{"@id": "s1", "vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected"}]}`, []string{}, unknown("products", "the document")},
		{"cyclonedx singular", cdxDoc(``, `, "affect": `+affects), []string{}, unknown("affect", "statement cyclonedx#0")},
		{"cyclonedx misspelled", cdxDoc(``, `, "afects": [{"ref": "a"}]`), []string{}, unknown("afects", "statement cyclonedx#0")},
		{"cyclonedx one letter away", cdxDoc(``, `, "effects": [{"ref": "a"}]`), []string{}, unknown("effects", "statement cyclonedx#0")},
		{"cyclonedx the field of openvex", cdxDoc(``, `, "products": `+list), []string{}, unknown("products", "statement cyclonedx#0")},

		// Capitals do not matter to the reader, so they are no misspelling.
		{"openvex capitals", ovexDoc(`, "Products": ` + list), []string{"pkg:npm/a"}, nil},
		{"cyclonedx capitals", cdxDoc(``, `, "Affects": `+affects), []string{"pkg:npm/a"}, nil},
		{"openvex capitals of the list", `{"@context": "https://openvex.dev/ns/v0.2.0", "Statements": [
			{"@id": "s1", "vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected", "product": "a"}]}`, []string{}, unknown("product", "statement s1")},
		// Products that were read limit the statement on their own.
		{"openvex read and unknown", ovexDoc(`, "products": ` + list + `, "package": "b"`), []string{"pkg:npm/a"}, nil},

		// Unread subcomponents would widen the statement to the whole product.
		{"openvex misspelled subcomponents", ovexDoc(`, "products": [{"@id": "pkg:npm/app", "subcomponent": ` + list + `}]`),
			[]string{}, unknown("subcomponent", "product pkg:npm/app")},
		{"openvex subcomponents under another name", ovexDoc(`, "products": [{"@id": "pkg:npm/app", "components": ` + list + `}]`),
			[]string{}, unknown("components", "product pkg:npm/app")},
		{"openvex read and unknown subcomponents", ovexDoc(`, "products": [{"@id": "pkg:npm/app", "subcomponents": ` + list + `, "component": "b"}]`),
			[]string{"pkg:npm/a"}, nil},
		{"openvex unknown field of the second product", ovexDoc(`, "products": [{"@id": "pkg:npm/b"}, {"@id": "pkg:npm/app", "component": "b"}]`),
			[]string{"pkg:npm/b"}, unknown("component", "product pkg:npm/app")},
		{"openvex unknown field of a product", ovexDoc(`, "products": [{"@id": "pkg:npm/app", "supplier": "s", "package_url": "pkg:npm/app"}]`),
			[]string{"pkg:npm/app"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := Parse([]byte(c.doc))
			if err != nil || len(doc.Statements) != 1 {
				t.Fatalf("doc = %+v, err = %v", doc, err)
			}
			s := doc.Statements[0]
			rules := StatementRules(s, fpDisposition, "")
			if got := bases(rules); !reflect.DeepEqual(got, c.bases) {
				t.Errorf("bases = %q, want %q", got, c.bases)
			}
			if got := UnmatchedProducts(s); !slices.Equal(got, c.unmatched) {
				t.Errorf("unmatched = %q, want %q", got, c.unmatched)
			}
		})
	}
}

// A CycloneDX vulnerability without an analysis is no statement. The position
// of a statement must still find its own fields.
func TestUnreadProductsFollowThePosition(t *testing.T) {
	doc, err := Parse([]byte(`{"bomFormat": "CycloneDX", "vulnerabilities": [
		{"id": "CVE-2026-1", "affect": [{"ref": "a"}]},
		{"id": "CVE-2026-2", "analysis": {"state": "false_positive"}},
		{"id": "CVE-2026-3", "analysis": {"state": "false_positive"}, "affect": [{"ref": "a"}]}]}`))
	if err != nil || len(doc.Statements) != 2 {
		t.Fatalf("doc = %+v, err = %v", doc, err)
	}
	for i, want := range []int{1, 0} {
		if got := len(StatementRules(doc.Statements[i], fpDisposition, "")); got != want {
			t.Errorf("%s: %d rules, want %d", doc.Statements[i].VulnID, got, want)
		}
	}
}

func TestUnreadProductsOfTheSecondOpenVEXStatement(t *testing.T) {
	doc, err := Parse([]byte(`{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
		{"vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected"},
		{"vulnerability": {"name": "CVE-2026-2"}, "status": "not_affected", "product": "a"}]}`))
	if err != nil || len(doc.Statements) != 2 {
		t.Fatalf("doc = %+v, err = %v", doc, err)
	}
	for i, want := range []int{1, 0} {
		if got := len(StatementRules(doc.Statements[i], fpDisposition, "")); got != want {
			t.Errorf("%s: %d rules, want %d", doc.Statements[i].VulnID, got, want)
		}
	}
}

func TestDistanceWithin(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"products", "products", true}, {"", "ab", true}, {"abc", "", false},
		{"prodcuts", "products", true}, {"prodts", "products", true}, {"prots", "products", false},
		{"impacts", "affects", false},
	}
	for _, c := range cases {
		if got := distanceWithin(c.a, c.b, 2); got != c.want {
			t.Errorf("%q to %q = %v", c.a, c.b, got)
		}
	}
}
