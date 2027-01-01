package cyclonedx

import (
	"reflect"
	"testing"
)

func TestSoftwareKey(t *testing.T) {
	for _, tc := range []struct{ purl, name, path, want string }{
		{"pkg:deb/debian/openssl@3.0.15-1?arch=amd64&distro=debian-12", "openssl", "", "pkg:deb/debian/openssl"},
		{"pkg:deb/debian/openssl@3.5.0-1?arch=i386&distro=debian-13", "openssl", "", "pkg:deb/debian/openssl"},
		{"pkg:npm/%40scope/a@1.0.0", "@scope/a", "/usr/lib/node_modules/@scope/a", "pkg:npm/%40scope/a"},
		{"pkg:npm/@scope/a", "@scope/a", "", "pkg:npm/@scope/a"},
		{"pkg:deb/debian/linux-image-6.1.0-13-amd64@6.1.55-1?arch=amd64", "", "", "pkg:deb/debian/linux-image"},
		{"pkg:deb/ubuntu/linux-modules-extra-6.8.0-31-generic@6.8.0-31.31", "", "", "pkg:deb/ubuntu/linux-modules-extra"},
		{"pkg:deb/debian/linux-libc-dev@6.1.55-1", "", "", "pkg:deb/debian/linux-libc-dev"},
		{"pkg:deb/debian/postgresql-16@16.1", "", "", "pkg:deb/debian/postgresql-16"},
		{"pkg:generic/tool@1.0?checksum=sha256:aa", "tool", "/opt/tool", "file:/opt/tool"},
		{"pkg:generic/tool@1.0?checksum=sha256:bb", "tool", "/tmp/tool", "file:/tmp/tool"},
		{"pkg:generic/tool@1.0", "tool", "", "pkg:generic/tool"},
		{"", "tool", "", "name:tool"},
		{"", "", "", ""},
	} {
		if got := SoftwareKey(tc.purl, tc.name, tc.path); got != tc.want {
			t.Errorf("SoftwareKey(%q, %q, %q) = %q, want %q", tc.purl, tc.name, tc.path, got, tc.want)
		}
	}
}

func hostList(t *testing.T, pkgs ...SBOMPackage) []HostSoftware {
	t.Helper()
	data, err := BuildSBOM(SBOMInventory{Packages: pkgs}, SBOMOptions{ToolName: "t", ToolVersion: "1", GeneratedAt: "2027-01-01T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseHostSoftware(data)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

func deb(name, version string) SBOMPackage {
	return SBOMPackage{Name: name, Version: version, Ecosystem: "deb", Purl: "pkg:deb/debian/" + name + "@" + version + "?arch=amd64"}
}

func TestCompareHostSoftware(t *testing.T) {
	before := hostList(t, deb("openssl", "3.0"), deb("vim", "9"), deb("linux-image-6.1.0-13-amd64", "6.1.55"), deb("curl", "8"))
	after := hostList(t, deb("nginx", "1.24"), deb("openssl", "3.1"), deb("linux-image-6.1.0-13-amd64", "6.1.55"),
		deb("linux-image-6.1.0-14-amd64", "6.1.60"), deb("curl", "8"))
	got := CompareHostSoftware(before, after)
	if len(got.Added) != 1 || got.Added[0].Name != "nginx" {
		t.Errorf("added = %+v, want nginx only: a kernel update is not new software", got.Added)
	}
	if len(got.Removed) != 1 || got.Removed[0].Name != "vim" {
		t.Errorf("removed = %+v, want vim", got.Removed)
	}
	want := []HostVersionChange{
		{Key: "pkg:deb/debian/linux-image", Name: "linux-image-6.1.0-13-amd64", From: []string{"6.1.55"}, To: []string{"6.1.55", "6.1.60"}},
		{Key: "pkg:deb/debian/openssl", Name: "openssl", From: []string{"3.0"}, To: []string{"3.1"}},
	}
	if !reflect.DeepEqual(got.Changed, want) {
		t.Errorf("changed = %+v, want %+v", got.Changed, want)
	}
	if !CompareHostSoftware(after, after).Empty() {
		t.Error("a list differs from itself")
	}
}

func TestHostAlerts(t *testing.T) {
	app := HostSoftware{Key: "a", Name: "nginx"}
	dep := HostSoftware{Key: "b", Name: "nginx-common", Role: HostRoleDependency}
	part := HostSoftware{Key: "c", Name: "golang.org/x/net", Role: HostRolePart}
	got := HostAlerts([]HostSoftware{dep, app, part})
	if len(got) != 1 || got[0].Name != "nginx" || len(got[0].With) != 1 || got[0].With[0].Name != "nginx-common" {
		t.Errorf("one installed program with its dependency = %+v", got)
	}
	if got := HostAlerts([]HostSoftware{dep}); len(got) != 1 || got[0].Name != "nginx-common" {
		t.Errorf("a dependency on its own = %+v, want its own alert", got)
	}
	if got := HostAlerts([]HostSoftware{part}); len(got) != 0 {
		t.Errorf("a library inside a known program = %+v, want none", got)
	}
}

func TestHostRoleIsReadFromTheDocument(t *testing.T) {
	p := deb("libfoo", "1")
	p.Properties = map[string]string{PropHostRole: HostRoleDependency}
	if got := hostList(t, p); len(got) != 1 || got[0].Role != HostRoleDependency {
		t.Errorf("role = %+v", got)
	}
	if _, err := ParseHostSoftware([]byte("{")); err == nil {
		t.Error("a broken document gave no error")
	}
}
