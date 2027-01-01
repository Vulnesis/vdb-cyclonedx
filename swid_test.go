package cyclonedx

import (
	"encoding/json"
	"testing"
)

func TestSWIDIsWrittenAndValid(t *testing.T) {
	const purl = "pkg:deb/debian/openssl@3.0.11-1?arch=amd64"
	inv := SBOMInventory{Packages: []SBOMPackage{{
		Name: "openssl", Version: "3.0.11-1", Ecosystem: "deb", Purl: purl,
		SWID: GeneratedSWID("vulnes.is", "openssl", "3.0.11-1", purl), SWIDOrigin: SWIDGenerated,
		ExternalReferences: []ExternalReference{
			{Type: "vcs", URL: "https://github.com/openssl/openssl"}, {Type: "distribution", URL: "https://deb.debian.org/debian"}, {Type: "vcs"},
		},
	}}}
	for _, spec := range []string{"1.5", "1.6", "1.7"} {
		data, err := BuildSBOM(inv, SBOMOptions{SpecVersion: spec, GeneratedAt: "2027-01-01T00:00:00Z"})
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		var doc Document
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		c := doc.Components[0]
		if c.SWID == nil || c.SWID.TagID != "vulnes.is__pkg:deb%2Fdebian%2Fopenssl@3.0.11-1%3Farch=amd64" {
			t.Errorf("%s: swid = %+v", spec, c.SWID)
		}
		if _, twice := c.Extra["swid"]; twice {
			t.Errorf("%s: swid is in Extra too", spec)
		}
		if len(c.ExternalReferences) != 2 {
			t.Errorf("%s: references = %+v, want the two with an address", spec, c.ExternalReferences)
		}
	}
}

func TestGeneratedSWIDNeedsAPackageURL(t *testing.T) {
	if got := GeneratedSWID("vulnes.is", "tool", "1", ""); got != nil {
		t.Errorf("got %+v for software without a package URL", got)
	}
}

func TestMergeKeepsTheSWIDTag(t *testing.T) {
	tag := &SWID{TagID: "vulnes.is__a", Name: "a"}
	dst := Component{Name: "a"}
	mergeComponent(&dst, Component{Name: "a", SWID: tag})
	if dst.SWID != tag {
		t.Errorf("swid = %+v after a merge", dst.SWID)
	}
}
