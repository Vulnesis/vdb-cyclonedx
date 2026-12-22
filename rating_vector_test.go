package cyclonedx

import (
	"strings"
	"testing"
)

func TestRatingVectorIsWrittenAndValid(t *testing.T) {
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	score := 9.8
	doc := minimalEmitDoc()
	doc.Vulnerabilities = []Vulnerability{{
		ID: "CVE-2020-14343",
		Ratings: []Rating{
			{Score: &score, Severity: "critical", Method: "CVSSv31", Vector: vector},
			{Severity: "high"},
		},
	}}
	out, err := doc.MarshalValidatedJSON()
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), `"vector"`); n != 1 {
		t.Fatalf("want one vector, from the rating that has it, got %d", n)
	}
	if !strings.Contains(string(out), vector) {
		t.Fatalf("vector missing from %s", out)
	}
}
