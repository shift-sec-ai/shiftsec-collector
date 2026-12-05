// Package host collects Linux host inventory.
package host

import (
	"errors"
	"io/fs"
	"os"
	"strings"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

// Collect reads inventory under SHIFTSEC_HOST_ROOT, which defaults to /.
// The hostname comes from the current UTS namespace.
func Collect() (contract.Host, []contract.Issue) {
	path := os.Getenv("SHIFTSEC_HOST_ROOT")
	if path == "" {
		path = "/"
	}
	return collect(path, os.Hostname)
}

func collect(path string, hostname func() (string, error)) (contract.Host, []contract.Issue) {
	host := contract.Host{Packages: []contract.Package{}}
	issues := []contract.Issue{}
	addIssue := func(scope string, err error) {
		reason := "parse_error"
		switch {
		case errors.Is(err, fs.ErrNotExist):
			reason = "not_found"
		case errors.Is(err, fs.ErrPermission):
			reason = "permission_denied"
		}
		issues = append(issues, contract.Issue{Scope: scope, Reason: reason})
	}

	name, err := hostname()
	name = strings.TrimSpace(name)
	if err != nil || name == "" || len(name) > 253 {
		addIssue("host_os", err)
		name = "unknown"
	}
	host.Hostname = name

	root, err := os.OpenRoot(path)
	if err != nil {
		addIssue("host_os", err)
		addIssue("host_packages", err)
		return host, issues
	}
	defer root.Close()

	// Use the rooted filesystem for all file reads, including relative symlinks.
	files := root.FS()
	osRelease, err := fs.ReadFile(files, "etc/os-release")
	if err == nil {
		host.OS, err = parseOSRelease(string(osRelease))
	}
	if err != nil {
		addIssue("host_os", err)
	}

	kernelRelease, err := fs.ReadFile(files, "proc/sys/kernel/osrelease")
	release := strings.TrimSpace(string(kernelRelease))
	if err != nil || release == "" || len(release) > 256 {
		addIssue("host_os", err)
	} else {
		host.KernelRelease = &release
	}

	status, err := fs.ReadFile(files, "var/lib/dpkg/status")
	if err == nil {
		var packages []contract.Package
		packages, err = parsePackages(string(status), host.OS)
		if err == nil {
			host.Packages = packages
		}
	}
	if err != nil {
		addIssue("host_packages", err)
	}
	return host, issues
}
