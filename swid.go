package cyclonedx

import (
	"net/url"
	"strings"
)

// SWID identifies a component by an ISO/IEC 19770-2 software identification tag.
type SWID struct {
	TagID      string `json:"tagId"`
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	TagVersion int    `json:"tagVersion,omitempty"`
	Patch      bool   `json:"patch,omitempty"`
	URL        string `json:"url,omitempty"`
}

// PropSBOMSWIDOrigin says who made a component's SWID tag: "vendor" for a tag
// the vendor installed with the software, "generated" for one made from the
// component's package URL.
const PropSBOMSWIDOrigin = "vulnetix:swid/origin"

// SWID tag origins.
const (
	SWIDFromVendor = "vendor"
	SWIDGenerated  = "generated"
)

// GeneratedSWID makes a tag for software whose vendor ships none. The tag id is
// the tag creator's domain and the package URL, so the same package version has
// the same tag on every host. It is nil without a name or a package URL: a tag
// that two different programs could share identifies neither.
func GeneratedSWID(creatorDomain, name, version, purl string) *SWID {
	if creatorDomain == "" || name == "" || purl == "" {
		return nil
	}

	return &SWID{
		TagID:   strings.ToLower(creatorDomain) + "__" + url.PathEscape(purl),
		Name:    name,
		Version: version,
	}
}
