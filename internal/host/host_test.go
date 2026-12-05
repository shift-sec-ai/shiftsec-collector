package host

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

func TestCollectDistributions(t *testing.T) {
	tests := []struct {
		id, version, prettyName, kernel string
		packages                        []contract.Package
	}{
		{
			id: "ubuntu", version: "24.04", prettyName: "Ubuntu 24.04 LTS", kernel: "6.8.0-60-generic",
			packages: []contract.Package{
				{Name: "openssl", Version: "3.0.13-0ubuntu3.6", Type: "deb", Architecture: ptr("amd64"),
					PURL: ptr("pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.6?arch=amd64&distro=ubuntu-24.04")},
			},
		},
		{
			id: "debian", version: "12", prettyName: "Debian GNU/Linux 12 (bookworm)", kernel: "6.1.0-37-amd64",
			packages: []contract.Package{
				{Name: "apache2", Version: "2.4.65-1~deb12u1", Type: "deb", Architecture: ptr("amd64"),
					PURL: ptr("pkg:deb/debian/apache2@2.4.65-1~deb12u1?arch=amd64&distro=debian-12")},
				{Name: "epoch-package", Version: "1:2.0+deb12u1", Type: "deb", Architecture: ptr("all"),
					PURL: ptr("pkg:deb/debian/epoch-package@1%3A2.0%2Bdeb12u1?arch=all&distro=debian-12")},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.id, func(t *testing.T) {
			got, issues := collect(filepath.Join("testdata", test.id), fixtureHostname)
			want := contract.Host{
				Hostname: "fixture-host", KernelRelease: &test.kernel, Packages: test.packages,
				OS: contract.HostOS{ID: &test.id, VersionID: &test.version, PrettyName: &test.prettyName},
			}
			if !reflect.DeepEqual(got, want) || len(issues) != 0 {
				t.Fatalf("unexpected host or issues: %+v, %+v", got, issues)
			}
			checkSnapshot(t, got, issues)
		})
	}
}

func TestCollectPackageFailures(t *testing.T) {
	for _, test := range []struct {
		name   string
		reason string
		stanza string
	}{
		{name: "missing_status_file", reason: "not_found"},
		{name: "missing_package_fields", reason: "parse_error", stanza: "Package: broken\nStatus: install ok installed"},
		{name: "invalid_selection", reason: "parse_error", stanza: "Package: broken\nStatus: invalid ok installed"},
		{name: "invalid_error_flag", reason: "parse_error", stanza: "Package: broken\nStatus: install invalid installed"},
		{name: "invalid_state", reason: "parse_error", stanza: "Package: broken\nStatus: install ok invalid"},
		{name: "multiline_status", reason: "parse_error", stanza: "Package: broken\nStatus: install ok installed\n invalid\nVersion: 1\nArchitecture: all"},
		{name: "multiline_package", reason: "parse_error", stanza: "Package: broken\n invalid\nStatus: install ok installed\nVersion: 1\nArchitecture: all"},
		{name: "multiline_version", reason: "parse_error", stanza: "Package: broken\nStatus: install ok installed\nVersion: 1\n\tinvalid\nArchitecture: all"},
		{name: "multiline_architecture", reason: "parse_error", stanza: "Package: broken\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n invalid"},
		{name: "package_with_spaces", reason: "parse_error", stanza: "Package: broken name\nStatus: install ok installed\nVersion: 1\nArchitecture: all"},
		{name: "version_with_spaces", reason: "parse_error", stanza: "Package: broken\nStatus: install ok installed\nVersion: 1 invalid\nArchitecture: all"},
		{name: "architecture_with_spaces", reason: "parse_error", stanza: "Package: broken\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64 arm64"},
		{name: "invalid_package_character", reason: "parse_error", stanza: "Package: broken/name\nStatus: install ok installed\nVersion: 1\nArchitecture: all"},
		{name: "invalid_version_revision", reason: "parse_error", stanza: "Package: broken\nStatus: install ok installed\nVersion: 1-\nArchitecture: all"},
		{name: "invalid_architecture_character", reason: "parse_error", stanza: "Package: broken\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64/arm64"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			for _, name := range []string{"etc/os-release", "proc/sys/kernel/osrelease"} {
				data, err := os.ReadFile(filepath.Join("testdata", "ubuntu", name))
				if err != nil {
					t.Fatal(err)
				}
				writeFixture(t, root, name, data)
			}
			if test.stanza != "" {
				status := "Package: valid\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\n" +
					test.stanza + "\n"
				writeFixture(t, root, "var/lib/dpkg/status", []byte(status))
			}
			host, issues := collect(root, fixtureHostname)
			want := []contract.Issue{{Scope: "host_packages", Reason: test.reason}}
			if host.Packages == nil || len(host.Packages) != 0 || !reflect.DeepEqual(issues, want) {
				t.Fatalf("unexpected packages or issues: %+v, %+v", host.Packages, issues)
			}
			checkSnapshot(t, host, issues)
		})
	}
}

func fixtureHostname() (string, error) {
	return "fixture-host", nil
}

func ptr(value string) *string {
	return &value
}

func writeFixture(t *testing.T, root, name string, data []byte) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func checkSnapshot(t *testing.T, host contract.Host, issues []contract.Issue) {
	t.Helper()
	status := "complete"
	if len(issues) != 0 {
		status = "partial"
	}
	data, err := json.Marshal(contract.Snapshot{
		SchemaVersion: "0.1.0",
		SnapshotID:    "b63f766c-734d-4c40-ab29-aa5b50f9cb75",
		CollectedAt:   "2026-01-01T00:00:00Z",
		Trigger:       "startup",
		Collector:     contract.Collector{Version: "0.1.0", OS: "linux", Arch: "amd64"},
		Host:          host,
		Containers:    []contract.Container{},
		Images:        []contract.Image{},
		Completeness:  contract.Completeness{Status: status, Issues: issues},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := contract.Validate(contract.KindSnapshot, data); err != nil {
		t.Fatal(err)
	}
}
