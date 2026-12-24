package vexrules

import (
	"encoding/json"
	"slices"
	"testing"
)

var fpDisposition = Disposition{Kind: KindFalsePositive, Rule: true, Active: true, SuppressionType: "false_positive"}

// bystander is a finding of the same vulnerability in a package no test
// document names. A rule that covers it has widened to every product.
var bystander = Finding{FindingID: "CVE-2026-1", Purl: "pkg:npm/bystander@1.0.0"}

func bases(rules []Rule) []string {
	out := []string{}
	for _, r := range rules {
		out = append(out, r.ProductPurlBase)
	}
	return out
}

func ovexDoc(products string) string {
	return `{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "d", "author": "a", "timestamp": "2026-10-01T00:00:00Z",
		"statements": [{"@id": "s1", "vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected",
		"justification": "component_not_present"` + products + `}]}`
}

func cdxDoc(components, affects string) string {
	return `{"bomFormat": "CycloneDX", "specVersion": "1.6",
		"metadata": {"component": {"bom-ref": "root", "name": "app"}}, "components": [` + components + `],
		"vulnerabilities": [{"id": "CVE-2026-1", "analysis": {"state": "false_positive"}` + affects + `}]}`
}

func csafDoc(product string) string {
	return `{"document": {"category": "csaf_vex", "tracking": {"id": "d"}, "publisher": {"name": "a"}},
		"product_tree": {"full_product_names": [` + product + `]},
		"vulnerabilities": [{"cve": "CVE-2026-1", "product_status": {"known_not_affected": ["P1"]},
		"flags": [{"label": "component_not_present", "product_ids": ["P1"]}]}]}`
}

// A product a document names without a usable purl must create no rule. It must
// never widen to the whole product or to every product of the vulnerability.
func TestNamedProductNeverWidens(t *testing.T) {
	cases := []struct {
		name      string
		doc       string
		bases     []string
		unmatched []string
	}{
		{"openvex no products field", ovexDoc(``), []string{""}, nil},
		{"openvex empty products", ovexDoc(`, "products": []`), []string{""}, nil},
		{"openvex purl", ovexDoc(`, "products": [{"@id": "pkg:npm/a@1.0.0"}]`), []string{"pkg:npm/a"}, nil},
		{"openvex purl type in capitals", ovexDoc(`, "products": [{"@id": "PKG:NPM/a@1.0.0"}]`), []string{"pkg:npm/a"}, nil},
		{"openvex hash urn", ovexDoc(`, "products": [{"@id": "urn:sha256:ab", "hashes": {"sha-256": "ab"}}]`),
			[]string{}, []string{"urn:sha256:ab"}},
		{"openvex hashes only", ovexDoc(`, "products": [{"hashes": {"sha-512": "cd", "sha-256": "ab"}}]`),
			[]string{}, []string{"sha-256:ab"}},
		{"openvex malformed hashes", ovexDoc(`, "products": [{"hashes": ["ab"]}]`),
			[]string{}, []string{"unnamed product 1 of statement s1"}},
		{"openvex cpe only", ovexDoc(`, "products": [{"identifiers": {"cpe23": "cpe:2.3:a:x:y"}}]`),
			[]string{}, []string{"cpe23:cpe:2.3:a:x:y"}},
		{"openvex empty product", ovexDoc(`, "products": [{}]`), []string{}, []string{"unnamed product 1 of statement s1"}},
		{"openvex bare name", ovexDoc(`, "products": [{"@id": "lodash"}]`), []string{}, []string{"lodash"}},
		{"openvex some with a purl", ovexDoc(`, "products": [{"@id": "urn:x"}, {"@id": "pkg:npm/a@1.0.0"}, {"@id": "urn:y"}]`),
			[]string{"pkg:npm/a"}, []string{"urn:x", "urn:y"}},
		{"openvex purl without a name", ovexDoc(`, "products": [{"@id": "pkg:npm"}, {"@id": "pkg:npm/"}, {"@id": "pkg:npm/@1.0.0"}, {"@id": "pkg:/a"}, {"@id": "pkg:"}, {"@id": "pkg:npm/%40scope/"}]`),
			[]string{}, []string{"pkg:npm", "pkg:npm/", "pkg:npm/@1.0.0", "pkg:/a", "pkg:", "pkg:npm/%40scope/"}},
		{"openvex malformed identifier, good id", ovexDoc(`, "products": [{"@id": "pkg:npm/a@1.0.0", "identifiers": {"purl": "a@1.0.0"}}]`),
			[]string{"pkg:npm/a"}, nil},
		{"openvex subcomponent without a purl", ovexDoc(`, "products": [{"@id": "pkg:npm/a@1.0.0", "subcomponents": [{"@id": "urn:z"}]}]`),
			[]string{}, []string{"urn:z"}},
		{"openvex subcomponent hashes only", ovexDoc(`, "products": [{"@id": "pkg:npm/a@1.0.0", "subcomponents": [{"hashes": {"sha-256": "ab"}}, {}]}]`),
			[]string{}, []string{"sha-256:ab", "unnamed subcomponent 2 of pkg:npm/a@1.0.0"}},
		{"openvex some subcomponents with a purl", ovexDoc(`, "products": [{"@id": "pkg:npm/a@1.0.0", "subcomponents": [{"@id": "urn:z"}, {"@id": "pkg:npm/b@2.0.0"}]}]`),
			[]string{"pkg:npm/b"}, []string{"urn:z"}},
		{"openvex subcomponent of a product without a purl", ovexDoc(`, "products": [{"@id": "urn:x", "subcomponents": [{"@id": "pkg:npm/b@2.0.0"}]}]`),
			[]string{"pkg:npm/b"}, nil},

		{"cyclonedx no affects", cdxDoc(``, ``), []string{""}, nil},
		{"cyclonedx component", cdxDoc(`{"bom-ref": "c1", "purl": "pkg:npm/a@1.0.0"}`, `, "affects": [{"ref": "c1"}]`), []string{"pkg:npm/a"}, nil},
		{"cyclonedx undefined ref", cdxDoc(``, `, "affects": [{"ref": "gone"}]`), []string{}, []string{"gone"}},
		{"cyclonedx root component", cdxDoc(``, `, "affects": [{"ref": "root"}]`), []string{}, []string{"root"}},
		{"cyclonedx component without a purl", cdxDoc(`{"bom-ref": "c1", "name": "a"}`, `, "affects": [{"ref": "c1"}]`), []string{}, []string{"c1"}},
		{"cyclonedx malformed purl", cdxDoc(`{"bom-ref": "c1", "purl": "npm/a@1.0.0"}`, `, "affects": [{"ref": "c1"}]`), []string{}, []string{"c1"}},
		{"cyclonedx malformed purl, good ref", cdxDoc(`{"bom-ref": "pkg:npm/a@1.0.0", "purl": "a"}`, `, "affects": [{"ref": "pkg:npm/a@1.0.0"}]`), []string{"pkg:npm/a"}, nil},
		{"cyclonedx empty ref", cdxDoc(``, `, "affects": [{}]`), []string{}, []string{"unnamed product 1 of statement cyclonedx#0"}},

		{"csaf purl", csafDoc(`{"product_id": "P1", "product_identification_helper": {"purl": "pkg:npm/a@1.0.0"}}`), []string{"pkg:npm/a"}, nil},
		{"csaf no purl", csafDoc(`{"product_id": "P1"}`), []string{}, []string{"P1"}},
		{"csaf undefined product", csafDoc(``), []string{}, []string{"P1"}},
		{"csaf malformed purl", csafDoc(`{"product_id": "P1", "product_identification_helper": {"purl": "a@1.0.0"}}`), []string{}, []string{"P1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := Parse([]byte(c.doc))
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Statements) != 1 {
				t.Fatalf("statements = %+v", doc.Statements)
			}
			s := doc.Statements[0]
			if d := Classify(s); !d.Rule || !d.Active {
				t.Fatalf("disposition = %+v, want an active rule: the case tests nothing otherwise", d)
			}
			rules := StatementRules(s, Classify(s), "")
			if got := bases(rules); !slices.Equal(got, c.bases) {
				t.Errorf("rule bases = %q, want %q", got, c.bases)
			}
			if got := UnmatchedProducts(s); !slices.Equal(got, c.unmatched) {
				t.Errorf("unmatched = %q, want %q", got, c.unmatched)
			}
			wide := len(s.Products) == 0
			for _, r := range rules {
				if RuleMatches(r, bystander) != wide {
					t.Errorf("rule %+v covers an unnamed package = %v, want %v", r, !wide, wide)
				}
			}
			// The statement is stored as JSON and read back by deferred work.
			raw, _ := json.Marshal(s)
			var back Statement
			if err := json.Unmarshal(raw, &back); err != nil {
				t.Fatal(err)
			}
			if got := bases(StatementRules(back, fpDisposition, "")); !slices.Equal(got, c.bases) {
				t.Errorf("after a round trip, rule bases = %q, want %q", got, c.bases)
			}
		})
	}
}

// A stored base that names no package was meant to narrow the rule. It must
// not match the findings that have no purl either.
func TestRuleWithUnusableBaseMatchesNothing(t *testing.T) {
	for _, base := range []string{"lodash", "urn:sha256:ab", "pkg:npm", "pkg:npm/", "pkg:"} {
		for _, purl := range []string{"", "lodash", "pkg:npm", base, "pkg:npm/lodash@1.0.0"} {
			r := Rule{VulnerabilityID: "CVE-1", ProductPurlBase: base}
			if RuleMatches(r, Finding{FindingID: "CVE-1", Purl: purl}) {
				t.Errorf("base %q matched a finding with purl %q", base, purl)
			}
		}
	}
}

func TestUnmatchedProductsNamesEachOnce(t *testing.T) {
	s := Statement{VulnID: "CVE-1", Products: []Product{{ID: "urn:x"}, {ID: "urn:x"}, {ID: "urn:y"}}}
	if got := UnmatchedProducts(s); !slices.Equal(got, []string{"urn:x", "urn:y"}) {
		t.Errorf("unmatched = %q", got)
	}
}
