package host

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

var errInvalidData = errors.New("invalid host inventory data")

func parseOSRelease(data string) (contract.HostOS, error) {
	var release contract.HostOS
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return contract.HostOS{}, errInvalidData
		}
		var field **string
		switch key {
		case "ID":
			field = &release.ID
		case "VERSION_ID":
			field = &release.VersionID
		case "PRETTY_NAME":
			field = &release.PrettyName
		default:
			continue
		}
		value, err := unquoteRelease(value)
		if err != nil {
			return contract.HostOS{}, err
		}
		if value == "" {
			*field = nil
		} else if validText(value) {
			*field = &value
		} else {
			return contract.HostOS{}, errInvalidData
		}
	}
	return release, nil
}

func unquoteRelease(value string) (string, error) {
	value = strings.TrimSpace(value)
	var quote byte
	if len(value) > 0 && (value[0] == '"' || value[0] == '\'') {
		quote = value[0]
		if len(value) < 2 || value[len(value)-1] != quote {
			return "", errInvalidData
		}
		value = value[1 : len(value)-1]
	}
	var decoded strings.Builder
	for i := 0; i < len(value); i++ {
		char := value[i]
		switch {
		case char == quote || (quote == 0 && strings.ContainsRune(" \t\"'", rune(char))):
			return "", errInvalidData
		case char == '\\' && quote != '\'':
			if i+1 == len(value) {
				return "", errInvalidData
			}
			if quote == 0 || strings.ContainsRune("\\\"$`", rune(value[i+1])) {
				i++
				char = value[i]
			}
		}
		decoded.WriteByte(char)
	}
	return decoded.String(), nil
}

func parsePackages(data string, release contract.HostOS) ([]contract.Package, error) {
	packages := []contract.Package{}
	fields := make(map[string]string)
	var previousField string
	for _, line := range strings.Split(data+"\n\n", "\n") {
		if strings.TrimSpace(line) == "" {
			if len(fields) == 0 {
				continue
			}
			status := strings.Fields(fields["status"])
			if len(status) != 3 ||
				!slices.Contains([]string{"unknown", "install", "hold", "deinstall", "purge"}, status[0]) ||
				!slices.Contains([]string{"ok", "reinstreq"}, status[1]) ||
				!slices.Contains([]string{"not-installed", "config-files", "half-installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending", "installed"}, status[2]) {
				return nil, errInvalidData
			}
			if status[0] == "install" && status[1] == "ok" && status[2] == "installed" {
				name, version, arch := fields["package"], fields["version"], fields["architecture"]
				if !validText(name) || !validText(version) || arch == "" || len(arch) > 32 || !utf8.ValidString(arch) {
					return nil, errInvalidData
				}
				purl := debPURL(name, version, arch, release)
				if len(purl) > 1024 || len(packages) == 20000 {
					return nil, errInvalidData
				}
				packages = append(packages, contract.Package{
					Name: name, Version: version, Type: "deb", Architecture: &arch, PURL: &purl,
				})
			}
			clear(fields)
			previousField = ""
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			switch previousField {
			case "", "status", "package", "version", "architecture":
				return nil, errInvalidData
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		key = strings.ToLower(key)
		if !ok || key == "" {
			return nil, errInvalidData
		}
		if _, exists := fields[key]; exists {
			return nil, errInvalidData
		}
		fields[key] = strings.TrimSpace(value)
		previousField = key
	}
	return packages, nil
}

func validText(value string) bool {
	return value != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= 512
}

func debPURL(name, version, arch string, release contract.HostOS) string {
	purl := "pkg:deb/"
	qualifiers := url.Values{"arch": {arch}}
	if release.ID != nil {
		id := strings.ToLower(*release.ID)
		purl += escapePURL(id) + "/"
		if release.VersionID != nil {
			qualifiers.Set("distro", id+"-"+*release.VersionID)
		}
	}
	return purl + escapePURL(strings.ToLower(name)) + "@" + escapePURL(version) +
		"?" + strings.ReplaceAll(qualifiers.Encode(), "+", "%20")
}

func escapePURL(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}
