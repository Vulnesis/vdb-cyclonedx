package cyclonedx

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// PropHostRole says how a component came to be on a host. It is absent for
// software that someone installed or started.
const PropHostRole = "vulnesis:host/role"

const (
	// HostRoleDependency is a package the package manager added for another one.
	HostRoleDependency = "dependency"
	// HostRolePart is a library built into, or shipped inside, a program that is
	// itself in the list.
	HostRolePart = "part"
)

// HostSoftware is one piece of software in a host's SBOM.
type HostSoftware struct {
	// Key names the software whatever its version: see SoftwareKey.
	Key     string `json:"key"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Purl    string `json:"purl,omitempty"`
	Role    string `json:"role,omitempty"`
	BOMRef  string `json:"-"`
}

// HostVersionChange is software whose installed versions differ between two lists.
type HostVersionChange struct {
	Key  string   `json:"key"`
	Name string   `json:"name"`
	From []string `json:"from"`
	To   []string `json:"to"`
}

// HostChanges is what differs between two lists of one host.
type HostChanges struct {
	Added   []HostSoftware      `json:"added,omitempty"`
	Changed []HostVersionChange `json:"changed,omitempty"`
	Removed []HostSoftware      `json:"removed,omitempty"`
}

// Empty reports that the two lists hold the same software in the same versions.
func (c HostChanges) Empty() bool {
	return len(c.Added)+len(c.Changed)+len(c.Removed) == 0
}

// kernelPackage is a Linux kernel package that has its version in its name. Each
// kernel update is a new name for software the host already had.
var kernelPackage = regexp.MustCompile(`^(linux-[a-z]+(?:-[a-z]+)*|kernel-[a-z]+(?:-[a-z]+)*)-\d[\w.+~:-]*$`)

// SoftwareKey names software whatever its version and architecture, so that an
// update is not read as new software. A program that no package manager knows is
// named by its path: another program with the same name is another program. It is
// "" when there is nothing to name it by.
func SoftwareKey(purl, name, path string) string {
	base, _, _ := strings.Cut(purl, "#")
	base, _, _ = strings.Cut(base, "?")
	if base == "" || strings.HasPrefix(base, "pkg:generic/") {
		if path != "" {
			return "file:" + path
		}
		if base == "" {
			if name == "" {
				return ""
			}

			return "name:" + name
		}
	}
	slash := strings.LastIndexByte(base, '/')
	if at := strings.LastIndexByte(base, '@'); at > slash {
		base = base[:at]
	}
	if m := kernelPackage.FindStringSubmatch(base[slash+1:]); m != nil {
		base = base[:slash+1] + m[1]
	}

	return base
}

// ParseHostSoftware lists the software of a host's SBOM, sorted by key and version.
func ParseHostSoftware(data []byte) ([]HostSoftware, error) {
	var doc struct {
		Components []Component `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("host software: %w", err)
	}
	out := make([]HostSoftware, 0, len(doc.Components))
	for _, c := range doc.Components {
		var role, path string
		for _, p := range c.Properties {
			switch p.Name {
			case PropHostRole:
				role = p.Value
			case PropSBOMInstalledPath:
				path = p.Value
			}
		}
		key := SoftwareKey(c.Purl, c.Name, path)
		if key == "" {
			continue
		}
		out = append(out, HostSoftware{Key: key, Name: c.Name, Version: c.Version, Purl: c.Purl, Role: role, BOMRef: c.BOMRef})
	}
	slices.SortStableFunc(out, func(a, b HostSoftware) int {
		if n := strings.Compare(a.Key, b.Key); n != 0 {
			return n
		}

		return strings.Compare(a.Version, b.Version)
	})

	return out, nil
}

// CompareHostSoftware says what changed from one list of a host to a later one.
// Both are as ParseHostSoftware returns them. Software in several versions, such
// as a kernel, appears once: under Changed when one of its versions came or went.
func CompareHostSoftware(before, after []HostSoftware) HostChanges {
	old, oldKeys := groupHostSoftware(before)
	cur, curKeys := groupHostSoftware(after)
	var out HostChanges
	for _, k := range curKeys {
		now := cur[k]
		was, known := old[k]
		if !known {
			out.Added = append(out.Added, now[0])

			continue
		}
		from, to := hostVersions(was), hostVersions(now)
		if !slices.Equal(from, to) {
			out.Changed = append(out.Changed, HostVersionChange{Key: k, Name: now[0].Name, From: from, To: to})
		}
	}
	for _, k := range oldKeys {
		if _, still := cur[k]; !still {
			out.Removed = append(out.Removed, old[k][0])
		}
	}

	return out
}

func groupHostSoftware(in []HostSoftware) (byKey map[string][]HostSoftware, keys []string) {
	byKey = make(map[string][]HostSoftware, len(in))
	for _, s := range in {
		if _, ok := byKey[s.Key]; !ok {
			keys = append(keys, s.Key)
		}
		byKey[s.Key] = append(byKey[s.Key], s)
	}

	return byKey, keys
}

func hostVersions(in []HostSoftware) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, s.Version)
	}
	slices.Sort(out)

	return slices.Compact(out)
}

// HostAlert is one alert about new software: the software, and the packages that
// came with it.
type HostAlert struct {
	HostSoftware
	With []HostSoftware `json:"with,omitempty"`
}

// HostAlerts turns software that was never on the host into alerts. There is one
// for each piece of software that someone installed or started. The packages the
// package manager added for them are named in the first alert; without any
// installed software each of them gets its own, so none goes unnoticed. A library
// inside a program is never an alert, since its program is.
func HostAlerts(added []HostSoftware) []HostAlert {
	var out []HostAlert
	var deps []HostSoftware
	for _, s := range added {
		switch s.Role {
		case HostRolePart:
		case HostRoleDependency:
			deps = append(deps, s)
		default:
			out = append(out, HostAlert{HostSoftware: s})
		}
	}
	if len(out) > 0 {
		out[0].With = deps

		return out
	}
	for _, s := range deps {
		out = append(out, HostAlert{HostSoftware: s})
	}

	return out
}
