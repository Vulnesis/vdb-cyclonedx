package cyclonedx

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The profile of a hardware bill of materials (HBOM): each device of a host is a
// "device" component, its firmware a "firmware" component and its driver a
// "device-driver" component that the device depends on. A property that holds a
// list appears once for each value, which CycloneDX allows.
const (
	PropHBOMProfile         = "vulnetix:hbom/profile"
	PropHBOMGenerator       = "vulnetix:hbom/generator"
	PropHBOMDevicesDetected = "vulnetix:hbom/devices-detected"

	PropDeviceClass   = "vulnetix:device/class"
	PropDeviceID      = "vulnetix:device/id" // "pci:8086:15f3", "usb:046d:c52b"
	PropDeviceSerial  = "vulnetix:device/serial"
	PropDeviceVirtual = "vulnetix:device/virtual"
	// PropHardwareID is one of the identifiers of the whole computer, on the
	// metadata component. A firmware release can be limited to some computers.
	PropHardwareID = "vulnetix:hardware/id"

	PropFirmwareGUID            = "vulnetix:firmware/guid"
	PropFirmwareFormat          = "vulnetix:firmware/version-format"
	PropFirmwareAdvisoryVersion = "vulnetix:firmware/advisory-version"
	PropFirmwareVendorID        = "vulnetix:firmware/vendor-id"
	PropFirmwareBranch          = "vulnetix:firmware/branch"
	PropFirmwareProduct         = "vulnetix:firmware/product"
)

// ToolHBOM is the default generator of a hardware bill of materials.
const ToolHBOM = "vulnesis-hbom"

// HBOMInventory is the hardware of one host.
type HBOMInventory struct {
	HardwareIDs []string
	Devices     []HBOMDevice
}

// HBOMDevice is one device. Key names it within the host ("pci-0000:00:1f.6") and
// makes its references, so it must be the same in every report.
type HBOMDevice struct {
	Key, Class, Name, Vendor string
	IDs                      []string
	// Serial is a personal detail of the owner. Leave it empty unless they asked.
	Serial                string
	Virtual               bool
	Driver, DriverVersion string
	// Firmware is nil when the system does not show the device's firmware.
	Firmware *HBOMFirmware
}

// HBOMFirmware is the firmware of a device, with what is needed to look it up.
type HBOMFirmware struct {
	// Version is the version as the LVFS catalogue writes it, and
	// AdvisoryVersions as the vendor does, where the two differ.
	Version          string
	AdvisoryVersions []string
	Format           string
	GUIDs, VendorIDs []string
	Branch           string
	// Products are names that advisories can use for the device.
	Products []string
}

// BuildHBOM maps a host's hardware to one validated CycloneDX document.
func BuildHBOM(inv HBOMInventory, opts SBOMOptions) ([]byte, error) {
	authorship := authorshipFrom(opts.Authorship, nonEmpty(opts.ToolName, ToolHBOM), opts.ToolVersion, opts.GeneratedAt, PhaseOperations)
	host, envProps := buildProjectComponent(opts.Project)
	host.Type = "device"
	if opts.Project == nil || opts.Project.Description == "" {
		host.Description = "Monitored host"
	}
	for _, id := range sortedSet(inv.HardwareIDs) {
		host.Properties = append(host.Properties, mkProp(PropHardwareID, id))
	}
	devices := slices.Clone(inv.Devices)
	sort.SliceStable(devices, func(i, j int) bool { return devices[i].Key < devices[j].Key })

	doc := &Document{
		BOMFormat:   "CycloneDX",
		SpecVersion: nonEmpty(opts.SpecVersion, DefaultSpecVersion),
		Metadata:    &Metadata{Component: host},
	}
	deps := map[string][]string{}
	valid := map[string]bool{host.BOMRef: true}
	add := func(parent string, c Component) {
		doc.Components = append(doc.Components, c)
		valid[c.BOMRef] = true
		deps[parent] = append(deps[parent], c.BOMRef)
	}
	count := 0
	for _, d := range devices {
		ref := "device:" + d.Key
		if d.Key == "" || d.Name == "" || valid[ref] {
			continue
		}
		count++
		add(host.BOMRef, d.component(ref))
		if d.Firmware != nil && d.Firmware.Version != "" {
			add(ref, d.firmware())
		}
		if d.Driver != "" {
			add(ref, Component{Type: "device-driver", BOMRef: "driver:" + d.Key, Name: d.Driver, Version: d.DriverVersion})
		}
	}
	doc.Metadata.Properties = append([]Property{
		mkProp(PropHBOMProfile, "hardware"),
		mkProp(PropHBOMGenerator, authorship.Tool.Name),
		mkProp(PropHBOMDevicesDetected, strconv.Itoa(count)),
	}, envProps...)
	if _, err := ApplyAuthorship(doc, authorship); err != nil {
		return nil, fmt.Errorf("hbom: %w", err)
	}
	doc.Dependencies = buildDeps(deps, valid)

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, violations, err := ValidateCycloneDX(data); err != nil {
		return nil, fmt.Errorf("hbom: validation error: %w", err)
	} else if len(violations) > 0 {
		return nil, fmt.Errorf("hbom: schema violation at %s: %s", violations[0].Path, violations[0].Message)
	}

	return data, nil
}

func (d HBOMDevice) component(ref string) Component {
	c := Component{Type: "device", BOMRef: ref, Name: d.Name, Publisher: d.Vendor}
	prop := func(name string, values ...string) {
		for _, v := range values {
			if v != "" {
				c.Properties = append(c.Properties, mkProp(name, v))
			}
		}
	}
	prop(PropDeviceClass, d.Class)
	prop(PropDeviceID, sortedSet(d.IDs)...)
	prop(PropDeviceSerial, d.Serial)
	if d.Virtual {
		prop(PropDeviceVirtual, "true")
	}

	return c
}

func (d HBOMDevice) firmware() Component {
	f := d.Firmware
	c := Component{
		Type: "firmware", BOMRef: "firmware:" + d.Key, Name: d.Name, Publisher: d.Vendor, Version: f.Version,
		Purl: FirmwarePurl(d.Vendor, d.Name, f.Version),
	}
	prop := func(name string, values ...string) {
		for _, v := range values {
			if v != "" {
				c.Properties = append(c.Properties, mkProp(name, v))
			}
		}
	}
	prop(PropFirmwareFormat, f.Format)
	// The order is the order in which the spellings are tried.
	prop(PropFirmwareAdvisoryVersion, f.AdvisoryVersions...)
	prop(PropFirmwareGUID, sortedSet(f.GUIDs)...)
	prop(PropFirmwareVendorID, sortedSet(f.VendorIDs)...)
	prop(PropFirmwareBranch, f.Branch)
	prop(PropFirmwareProduct, sortedSet(f.Products)...)

	return c
}

// FirmwarePurl is the package URL of a device's firmware. There is no purl type
// for firmware, so it is a generic one with the vendor as its namespace.
func FirmwarePurl(vendor, name, version string) string {
	slug := func(s string) string {
		return url.PathEscape(strings.Join(strings.Fields(strings.ToLower(s)), "-"))
	}
	p := "pkg:generic/"
	if v := slug(vendor); v != "" {
		p += v + "/"
	}
	p += slug(name)
	if version != "" {
		p += "@" + url.PathEscape(version)
	}

	return p
}

// FirmwareComponent is a firmware component read from a hardware bill of materials.
type FirmwareComponent struct {
	BOMRef, Name, Vendor, Purl string
	HBOMFirmware
}

// IsHBOM reports whether a document has the hardware profile.
func IsHBOM(doc *Document) bool {
	return doc != nil && doc.Metadata != nil && slices.ContainsFunc(doc.Metadata.Properties, func(p Property) bool { return p.Name == PropHBOMProfile })
}

// ParseHBOM reads the identifiers of the computer and each firmware component of
// a document that BuildHBOM made. It fails on a document without that profile, so
// that a software list is never read as hardware without any firmware.
func ParseHBOM(data []byte) (hardwareIDs []string, firmware []FirmwareComponent, err error) {
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("hbom: %w", err)
	}
	if !IsHBOM(&doc) {
		return nil, nil, fmt.Errorf("hbom: the document has no %s property", PropHBOMProfile)
	}
	if doc.Metadata.Component != nil {
		hardwareIDs = propValues(doc.Metadata.Component.Properties, PropHardwareID)
	}
	for _, c := range doc.Components {
		if c.Type != "firmware" {
			continue
		}
		f := FirmwareComponent{BOMRef: c.BOMRef, Name: c.Name, Vendor: c.Publisher, Purl: c.Purl}
		f.Version = c.Version
		f.AdvisoryVersions = propValues(c.Properties, PropFirmwareAdvisoryVersion)
		f.GUIDs = propValues(c.Properties, PropFirmwareGUID)
		f.VendorIDs = propValues(c.Properties, PropFirmwareVendorID)
		f.Products = propValues(c.Properties, PropFirmwareProduct)
		if v := propValues(c.Properties, PropFirmwareFormat); len(v) > 0 {
			f.Format = v[0]
		}
		if v := propValues(c.Properties, PropFirmwareBranch); len(v) > 0 {
			f.Branch = v[0]
		}
		firmware = append(firmware, f)
	}

	return hardwareIDs, firmware, nil
}

func propValues(props []Property, name string) []string {
	var out []string
	for _, p := range props {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}

	return out
}

func sortedSet(in []string) []string {
	out := slices.DeleteFunc(slices.Clone(in), func(s string) bool { return s == "" })
	slices.Sort(out)

	return slices.Compact(out)
}
