package docker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

const responseTimeout = 10 * time.Second

// maxLabelLength is the inventory snapshot schema limit in Unicode code points.
const maxLabelLength = 512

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
	containers, images, err := c.inventory(ctx)
	if err != nil {
		return []contract.Container{}, []contract.Image{}, []contract.Issue{
			{Scope: "containers", Reason: "docker_unavailable"},
		}
	}
	return containers, images, []contract.Issue{}
}

func (c *Client) inventory(ctx context.Context) ([]contract.Container, []contract.Image, error) {
	var running []struct{ ID string }
	if err := c.decodeInventory(ctx, "/containers/json", &running); err != nil {
		return nil, nil, err
	}

	containers := make([]contract.Container, 0, len(running))
	images := []contract.Image{}
	seenImages := make(map[string]bool)
	for _, entry := range running {
		var details containerDetails
		path := "/containers/" + url.PathEscape(entry.ID) + "/json"
		err := c.decodeInventory(ctx, path, &details)
		if err == statusError(http.StatusNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if !details.State.Running {
			continue
		}
		containers = append(containers, details.container())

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
			return nil, nil, err
		}
		image.ID = metadata.ID
		image.RepoTags = append(image.RepoTags, metadata.RepoTags...)
		image.RepoDigests = append(image.RepoDigests, metadata.RepoDigests...)
		images = append(images, image)
		seenImages[details.Image] = true
	}

	return containers, images, nil
}

func (c *Client) decodeInventory(ctx context.Context, path string, result any) error {
	ctx, cancel := context.WithTimeout(ctx, responseTimeout)
	defer cancel()
	return c.decode(ctx, path, result)
}

func (d containerDetails) container() contract.Container {
	container := contract.Container{
		ID:        d.ID,
		Name:      strings.TrimPrefix(d.Name, "/"),
		ImageRef:  d.Config.Image,
		ImageID:   d.Image,
		StartedAt: d.State.StartedAt,
		Labels:    make(map[string]string),
		Ports:     []contract.Port{},
		Networks:  make([]string, 0, len(d.NetworkSettings.Networks)),
	}
	for _, key := range labelAllowlist {
		if value, ok := d.Config.Labels[key]; ok && utf8.RuneCountInString(value) <= maxLabelLength {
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
	return container
}

func validPort(value string) bool {
	port, err := strconv.ParseUint(value, 10, 16)
	return err == nil && port > 0 && strconv.FormatUint(port, 10) == value
}
