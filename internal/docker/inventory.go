package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

const responseTimeout = 10 * time.Second

// Inventory snapshot schema limits. Text length is measured in Unicode code points.
const (
	maxContainers  = 500 // Also bounds images, since each retained container contributes at most one.
	maxTextLength  = 512
	maxNetworks    = 64
	maxPorts       = 256
	maxRepoTags    = 64
	maxRepoDigests = 64
)

var labelAllowlist = [...]string{
	"org.opencontainers.image.source",
	"org.opencontainers.image.revision",
	"org.opencontainers.image.version",
	"com.docker.compose.project",
	"com.docker.compose.service",
}

type containerDetails struct {
	ID     string
	Name   string
	Image  string
	Config struct {
		Image  string
		Labels map[string]string
	}
	State struct {
		Running   bool
		StartedAt string
	}
	NetworkSettings struct {
		Ports    map[string][]portBinding
		Networks map[string]struct{}
	}
}

type portBinding struct {
	HostIP   string
	HostPort string
}

// Inventory returns running containers and their distinct images.
// If a Docker request fails, both lists are empty and the issue describes the scope.
func (c *Client) Inventory(ctx context.Context) ([]contract.Container, []contract.Image, []contract.Issue) {
	containers, images, issues, err := c.inventory(ctx)
	if err != nil {
		return []contract.Container{}, []contract.Image{}, []contract.Issue{
			{Scope: "containers", Reason: "docker_unavailable"},
		}
	}
	return containers, images, issues
}

func (c *Client) inventory(ctx context.Context) ([]contract.Container, []contract.Image, []contract.Issue, error) {
	var running []struct{ ID string }
	if err := c.decodeInventory(ctx, "/containers/json", &running); err != nil {
		return nil, nil, nil, err
	}

	containers := make([]contract.Container, 0, min(len(running), maxContainers))
	images := []contract.Image{}
	seenImages := make(map[string]bool)
	invalidText := make(map[string]bool)
	var containersTruncated, networksTruncated, portsTruncated, tagsTruncated, digestsTruncated bool
	for _, entry := range running {
		var details containerDetails
		path := "/containers/" + url.PathEscape(entry.ID) + "/json"
		err := c.decodeInventory(ctx, path, &details)
		if err == statusError(http.StatusNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, nil, err
		}
		if !details.State.Running {
			continue
		}
		name := strings.TrimPrefix(details.Name, "/")
		nameValid := validText(name)
		imageRefValid := validText(details.Config.Image)
		if !nameValid {
			invalidText["name"] = true
		}
		if !imageRefValid {
			invalidText["image_ref"] = true
		}
		if !nameValid || !imageRefValid {
			continue
		}
		if len(containers) == maxContainers {
			containersTruncated = true
			break
		}
		container, truncated := details.container(name)
		container.Networks = filterText(container.Networks, "networks", invalidText)
		if len(container.Networks) > maxNetworks {
			container.Networks = container.Networks[:maxNetworks]
			networksTruncated = true
		}
		containers = append(containers, container)
		portsTruncated = portsTruncated || truncated

		if seenImages[details.Image] {
			continue
		}
		image := contract.Image{
			RepoTags:    []string{},
			RepoDigests: []string{},
			SBOM:        contract.SBOM{Status: "failed"},
			Packages:    []contract.Package{},
		}
		var metadata struct {
			ID          string
			RepoTags    []string
			RepoDigests []string
		}
		path = "/images/" + url.PathEscape(details.Image) + "/json"
		if err := c.decodeInventory(ctx, path, &metadata); err != nil {
			return nil, nil, nil, err
		}
		image.ID = metadata.ID
		metadata.RepoTags = filterText(metadata.RepoTags, "repo_tags", invalidText)
		metadata.RepoDigests = filterText(metadata.RepoDigests, "repo_digests", invalidText)
		image.RepoTags = append(image.RepoTags, metadata.RepoTags[:min(len(metadata.RepoTags), maxRepoTags)]...)
		image.RepoDigests = append(image.RepoDigests, metadata.RepoDigests[:min(len(metadata.RepoDigests), maxRepoDigests)]...)
		tagsTruncated = tagsTruncated || len(metadata.RepoTags) > maxRepoTags
		digestsTruncated = digestsTruncated || len(metadata.RepoDigests) > maxRepoDigests
		images = append(images, image)
		seenImages[details.Image] = true
	}

	issues := []contract.Issue{}
	if containersTruncated {
		detail := fmt.Sprintf("Omitted running containers beyond the inventory limit of %d and images referenced only by omitted containers", maxContainers)
		issues = append(issues, contract.Issue{Scope: "containers", Reason: "unsupported", Detail: &detail})
	}
	for _, field := range []struct {
		name      string
		limit     int
		truncated bool
	}{
		{"ports", maxPorts, portsTruncated},
		{"repo_tags", maxRepoTags, tagsTruncated},
		{"repo_digests", maxRepoDigests, digestsTruncated},
		{"networks", maxNetworks, networksTruncated},
	} {
		if field.truncated {
			detail := fmt.Sprintf("Omitted entries from %s beyond the inventory limit of %d per item", field.name, field.limit)
			issues = append(issues, contract.Issue{Scope: "containers", Reason: "unsupported", Detail: &detail})
		}
	}
	for _, field := range []string{"name", "image_ref", "networks", "repo_tags", "repo_digests"} {
		if invalidText[field] {
			detail := fmt.Sprintf("Omitted inventory with values outside the %s length range of 1 to %d characters", field, maxTextLength)
			issues = append(issues, contract.Issue{Scope: "containers", Reason: "unsupported", Detail: &detail})
		}
	}
	return containers, images, issues, nil
}

func (c *Client) decodeInventory(ctx context.Context, path string, result any) error {
	ctx, cancel := context.WithTimeout(ctx, responseTimeout)
	defer cancel()
	return c.decode(ctx, path, result)
}

func (d containerDetails) container(name string) (contract.Container, bool) {
	container := contract.Container{
		ID:        d.ID,
		Name:      name,
		ImageRef:  d.Config.Image,
		ImageID:   d.Image,
		StartedAt: d.State.StartedAt,
		Labels:    make(map[string]string),
		Ports:     []contract.Port{},
		Networks:  make([]string, 0, len(d.NetworkSettings.Networks)),
	}
	for _, key := range labelAllowlist {
		if value, ok := d.Config.Labels[key]; ok && utf8.RuneCountInString(value) <= maxTextLength {
			container.Labels[key] = value
		}
	}
	for network := range d.NetworkSettings.Networks {
		container.Networks = append(container.Networks, network)
	}
	sort.Strings(container.Networks)

	keys := make([]string, 0, len(d.NetworkSettings.Ports))
	for key := range d.NetworkSettings.Ports {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		number, protocol, _ := strings.Cut(key, "/")
		if !validPort(number) || (protocol != "tcp" && protocol != "udp" && protocol != "sctp") {
			continue
		}
		for _, binding := range d.NetworkSettings.Ports[key] {
			if !validPort(binding.HostPort) {
				continue
			}
			if len(container.Ports) == maxPorts {
				return container, true
			}
			hostPort := json.Number(binding.HostPort)
			port := contract.Port{
				ContainerPort: json.Number(number),
				Protocol:      protocol,
				HostPort:      &hostPort,
			}
			if binding.HostIP != "" {
				port.HostIP = &binding.HostIP
			}
			container.Ports = append(container.Ports, port)
		}
	}
	return container, false
}

func validText(value string) bool {
	return value != "" && utf8.RuneCountInString(value) <= maxTextLength
}

func filterText(values []string, field string, invalidText map[string]bool) []string {
	filtered := slices.DeleteFunc(values, func(value string) bool { return !validText(value) })
	if len(filtered) != len(values) {
		invalidText[field] = true
	}
	return filtered
}

func validPort(value string) bool {
	port, err := strconv.ParseUint(value, 10, 16)
	return err == nil && port > 0 && strconv.FormatUint(port, 10) == value
}
