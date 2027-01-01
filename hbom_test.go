package cyclonedx

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func hardware() HBOMInventory {
	return HBOMInventory{
		HardwareIDs: []string{"bbbb", "aaaa", "bbbb"},
		Devices: []HBOMDevice{
			{Key: "pci-0000:02:00.0", Class: "disk", Name: "HFS001TEJ9X162N", Vendor: "SK hynix", IDs: []string{"pci:1c5c:1d59"}, Driver: "nvme",
				Firmware: &HBOMFirmware{Version: "51730A10", Format: "plain", GUIDs: []string{"g2", "g1"}, VendorIDs: []string{"PCI:0x1C5C"}}},
			{Key: "dmi-bios", Class: "bios", Name: "ThinkPad P16s Gen 2", Vendor: "Lenovo",
				Firmware: &HBOMFirmware{Version: "0.1.35", AdvisoryVersions: []string{"1.35", "R2FET55W"}, Format: "triplet", GUIDs: []string{"g0"}, Products: []string{"ThinkPad P16s Gen 2"}}},
			{Key: "pci-0000:00:14.0", Class: "usb-controller", Name: "xHCI", Vendor: "AMD", Virtual: true},
			{Key: "pci-0000:00:14.0", Name: "the same place twice"},
			{Name: "no place"},
		},
	}
}

func TestBuildHBOM(t *testing.T) {
	opts := SBOMOptions{GeneratedAt: "2027-01-01T00:00:00Z", Project: &AIBOMProject{Name: "web-1"}}
	for _, spec := range []string{"1.5", "1.6", "1.7"} {
		opts.SpecVersion = spec
		data, err := BuildHBOM(hardware(), opts)
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		ids, fw, err := ParseHBOM(data)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ids, []string{"aaaa", "bbbb"}) || len(fw) != 2 {
			t.Fatalf("%s: ids %v, firmware %+v", spec, ids, fw)
		}
		want := FirmwareComponent{
			BOMRef: "firmware:dmi-bios", Name: "ThinkPad P16s Gen 2", Vendor: "Lenovo", Purl: "pkg:generic/lenovo/thinkpad-p16s-gen-2@0.1.35",
			HBOMFirmware: *hardware().Devices[1].Firmware,
		}
		if !reflect.DeepEqual(fw[0], want) {
			t.Errorf("%s: got  %+v\nwant %+v", spec, fw[0], want)
		}
		var doc Document
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		types := map[string]int{}
		for _, c := range doc.Components {
			types[c.Type]++
		}
		if want := map[string]int{"device": 3, "firmware": 2, "device-driver": 1}; !reflect.DeepEqual(types, want) {
			t.Errorf("%s: components %v, want %v", spec, types, want)
		}
	}
}

// The order in which a host lists its devices changes from boot to boot, and
// must not make a new version of the document.
func TestBuildHBOMIsTheSameInAnyOrder(t *testing.T) {
	opts := SBOMOptions{GeneratedAt: "2027-01-01T00:00:00Z", Project: &AIBOMProject{Name: "web-1"}}
	inv := hardware()
	inv.Devices = inv.Devices[:3]
	a, err := BuildHBOM(inv, opts)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(inv.Devices)
	slices.Reverse(inv.HardwareIDs)
	b, err := BuildHBOM(inv, opts)
	if err != nil {
		t.Fatal(err)
	}
	if hash(t, a) != hash(t, b) {
		t.Errorf("two documents for one host:\n%s\n%s", a, b)
	}
}

func TestParseHBOMRefusesASoftwareList(t *testing.T) {
	sbom, err := BuildSBOM(SBOMInventory{Packages: []SBOMPackage{{Name: "a", Version: "1", Ecosystem: "npm"}}}, SBOMOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range [][]byte{sbom, []byte(`{}`), []byte(`x`)} {
		if _, _, err := ParseHBOM(doc); err == nil {
			t.Errorf("%.40s was read as hardware", doc)
		}
	}
}

func hash(t *testing.T, doc []byte) string {
	t.Helper()
	h, err := ContentHash(doc)
	if err != nil {
		t.Fatal(err)
	}

	return h
}

func TestContentHash(t *testing.T) {
	const base = `{"serialNumber":"1","metadata":{"timestamp":"a","component":{"name":"h"}},"components":[{"name":"x","version":"1"}]}`
	same := `{ "serialNumber": "2", "metadata": {"timestamp": "b", "component": {"name": "h"}}, "components": [ {"name": "x", "version": "1"} ] }`
	if hash(t, []byte(base)) != hash(t, []byte(same)) {
		t.Error("the serial number, the time or the spacing counts")
	}
	for _, other := range []string{
		`{"metadata":{"component":{"name":"h"}},"components":[{"name":"x","version":"2"}]}`,
		`{"metadata":{"component":{"name":"i"}},"components":[{"name":"x","version":"1"}]}`,
		`{"metadata":{"component":{"name":"h"}},"components":[{"name":"x","version":"1"}],"dependencies":[{"ref":"x"}]}`,
	} {
		if hash(t, []byte(base)) == hash(t, []byte(other)) {
			t.Errorf("%s has the same hash", other)
		}
	}
	if _, err := ContentHash([]byte("x")); err == nil {
		t.Error("text that is not JSON has a hash")
	}
}
