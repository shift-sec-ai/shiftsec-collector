package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

func fakeClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	// Use a short relative address to fit the Unix socket path limit.
	t.Chdir(t.TempDir())
	listener, err := net.Listen("unix", "docker.sock")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("fake Docker received %s, want GET", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		handler(w, r)
	})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve fake Docker: %v", err)
		}
	}()
	t.Cleanup(func() {
		server.Close()
		<-done
	})
	return newClient("docker.sock")
}

func TestInventory(t *testing.T) {
	id := strings.Repeat("a", 64)
	otherID := strings.Repeat("b", 64)
	imageID := "sha256:" + strings.Repeat("c", 64)
	maxLengthLabel := strings.Repeat("\u754c", 512)
	overlengthLabel := maxLengthLabel + "x"
	var imageRequests atomic.Int32
	client := fakeClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			io.WriteString(w, `[{"Id":"`+id+`"},{"Id":"`+otherID+`"},{"Id":"removed"}]`)
		case "/containers/removed/json":
			http.NotFound(w, r)
		case "/containers/" + id + "/json", "/containers/" + otherID + "/json":
			containerID := strings.Split(r.URL.Path, "/")[2]
			io.WriteString(w, `{
				"Id":"`+containerID+`",
				"Name":"/demo",
				"Image":"`+imageID+`",
				"Config":{
					"Image":"demo:latest",
					"Env":["SECRET=hidden"],
					"Labels":{
						"com.docker.compose.service":"demo",
						"com.docker.compose.project":"`+maxLengthLabel+`",
						"org.opencontainers.image.version":"`+overlengthLabel+`",
						"private":"hidden"
					}
				},
				"State":{"Running":true,"StartedAt":"2026-12-01T09:12:44Z"},
				"Mounts":[{"Source":"/private/hidden"}],
				"NetworkSettings":{
					"Ports":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8082"}],"81/tcp":null},
					"Networks":{"demo_default":{},"bridge":{}}
				}
			}`)
		case "/images/" + imageID + "/json":
			imageRequests.Add(1)
			io.WriteString(w, `{"Id":"`+imageID+`","RepoTags":["demo:latest"],"RepoDigests":["demo@`+imageID+`"]}`)
		default:
			t.Errorf("unexpected Docker endpoint %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})

	containers, images, issues := client.Inventory(t.Context())
	hostIP := "127.0.0.1"
	hostPort := json.Number("8082")
	wantLabels := map[string]string{
		"com.docker.compose.service": "demo",
		"com.docker.compose.project": maxLengthLabel,
	}
	wantContainer := contract.Container{
		ID:        id,
		Name:      "demo",
		ImageRef:  "demo:latest",
		ImageID:   imageID,
		StartedAt: "2026-12-01T09:12:44Z",
		Labels:    wantLabels,
		Ports:     []contract.Port{{ContainerPort: "80", Protocol: "tcp", HostIP: &hostIP, HostPort: &hostPort}},
		Networks:  []string{"bridge", "demo_default"},
	}
	wantOther := wantContainer
	wantOther.ID = otherID
	if !reflect.DeepEqual(containers, []contract.Container{wantContainer, wantOther}) || len(issues) != 0 {
		t.Fatalf("unexpected containers or issues: %+v, %+v", containers, issues)
	}
	wantImage := contract.Image{
		ID:          imageID,
		RepoTags:    []string{"demo:latest"},
		RepoDigests: []string{"demo@" + imageID},
		SBOM:        contract.SBOM{Status: "failed"},
		Packages:    []contract.Package{},
	}
	if !reflect.DeepEqual(images, []contract.Image{wantImage}) || imageRequests.Load() != 1 {
		t.Fatalf("unexpected images or request count: %+v, %d", images, imageRequests.Load())
	}
	result, err := json.Marshal(containers)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"SECRET", "Mounts", "hidden"} {
		if strings.Contains(string(result), private) {
			t.Errorf("inventory contains private field or value %q", private)
		}
	}
}

func TestInventoryCollectionLimits(t *testing.T) {
	const (
		portsIssue    = "Omitted entries from ports beyond the inventory limit of 256 per item"
		tagsIssue     = "Omitted entries from repo_tags beyond the inventory limit of 64 per item"
		digestsIssue  = "Omitted entries from repo_digests beyond the inventory limit of 64 per item"
		networksIssue = "Omitted entries from networks beyond the inventory limit of 64 per item"
	)
	for _, tt := range []struct {
		name          string
		extraPorts    int
		extraTags     int
		extraDigests  int
		extraNetworks int
		wantDetails   []string
	}{
		{name: "at limits"},
		{name: "ports above limit", extraPorts: 1, wantDetails: []string{portsIssue}},
		{name: "tags above limit", extraTags: 1, wantDetails: []string{tagsIssue}},
		{name: "digests above limit", extraDigests: 1, wantDetails: []string{digestsIssue}},
		{name: "networks above limit", extraNetworks: 1, wantDetails: []string{networksIssue}},
		{
			name:          "above all limits",
			extraPorts:    1,
			extraTags:     1,
			extraDigests:  1,
			extraNetworks: 1,
			wantDetails:   []string{portsIssue, tagsIssue, digestsIssue, networksIssue},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const containerID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			const imageID = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
			var details containerDetails
			details.ID = containerID
			details.Name = "/demo"
			details.Image = imageID
			details.Config.Image = "demo:latest"
			details.State.Running = true
			details.State.StartedAt = "2026-12-01T09:12:44Z"
			bindings := make([]portBinding, 256+tt.extraPorts)
			for i := range bindings {
				bindings[i] = portBinding{HostPort: fmt.Sprint(8000 + i)}
			}
			// An invalid binding after the limit should not trigger a truncation issue.
			details.NetworkSettings.Ports = map[string][]portBinding{
				"80/tcp": append(bindings, portBinding{HostPort: "0"}),
			}
			networks := make([]string, 64+tt.extraNetworks)
			details.NetworkSettings.Networks = make(map[string]struct{}, len(networks))
			for i := range networks {
				networks[i] = fmt.Sprintf("network-%02d", i)
				details.NetworkSettings.Networks[networks[i]] = struct{}{}
			}
			tags := make([]string, 64+tt.extraTags)
			for i := range tags {
				tags[i] = fmt.Sprintf("demo:v%d", i)
			}
			digests := make([]string, 64+tt.extraDigests)
			for i := range digests {
				digests[i] = fmt.Sprintf("demo-%d@%s", i, imageID)
			}
			client := fakeClient(t, func(w http.ResponseWriter, r *http.Request) {
				var response any
				switch r.URL.Path {
				case "/containers/json":
					response = []map[string]string{{"Id": containerID}}
				case "/containers/" + containerID + "/json":
					response = details
				case "/images/" + imageID + "/json":
					response = map[string]any{"Id": imageID, "RepoTags": tags, "RepoDigests": digests}
				default:
					t.Errorf("unexpected Docker endpoint %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if err := json.NewEncoder(w).Encode(response); err != nil {
					t.Errorf("encode Docker response: %v", err)
				}
			})

			containers, images, issues := client.Inventory(t.Context())
			if len(containers) != 1 || len(images) != 1 {
				t.Fatalf("got %d containers and %d images, want one of each", len(containers), len(images))
			}
			if ports := containers[0].Ports; len(ports) != 256 {
				t.Fatalf("got %d ports, want 256", len(ports))
			}
			for i, port := range containers[0].Ports {
				if port.HostPort == nil || string(*port.HostPort) != bindings[i].HostPort {
					t.Fatalf("port %d has host port %v, want %s", i, port.HostPort, bindings[i].HostPort)
				}
			}
			if !reflect.DeepEqual(images[0].RepoTags, tags[:64]) || !reflect.DeepEqual(images[0].RepoDigests, digests[:64]) {
				t.Fatal("image does not contain the first 64 repository tags and digests")
			}
			if !slices.Equal(containers[0].Networks, networks[:64]) {
				t.Fatal("container does not contain the first 64 sorted networks")
			}
			if len(issues) != len(tt.wantDetails) {
				t.Fatalf("got %d issues, want %d", len(issues), len(tt.wantDetails))
			}
			for i, issue := range issues {
				if issue.Scope != "containers" || issue.Reason != "unsupported" || issue.Detail == nil || *issue.Detail != tt.wantDetails[i] {
					t.Errorf("issue %d = %+v, want containers/unsupported with detail %q", i, issue, tt.wantDetails[i])
				}
			}
		})
	}
}

func TestInventoryContainerAndImageLimits(t *testing.T) {
	for _, tt := range []struct {
		name  string
		count int
	}{
		{name: "at limits", count: 500},
		{name: "above limits", count: 501},
	} {
		t.Run(tt.name, func(t *testing.T) {
			entries := make([]struct{ ID string }, tt.count)
			responses := make(map[string]any)
			for i := range entries {
				id := fmt.Sprintf("%064x", i)
				imageID := "sha256:" + id
				entries[i].ID = id
				var details containerDetails
				details.ID = id
				details.Name = fmt.Sprintf("/demo-%d", i)
				details.Image = imageID
				details.Config.Image = "demo:latest"
				details.State.Running = true
				details.State.StartedAt = "2026-12-01T09:12:44Z"
				responses["/containers/"+id+"/json"] = details
				if i < 500 {
					responses["/images/"+imageID+"/json"] = map[string]string{"Id": imageID}
				}
			}
			responses["/containers/json"] = entries
			client := fakeClient(t, func(w http.ResponseWriter, r *http.Request) {
				response, ok := responses[r.URL.Path]
				if !ok {
					t.Errorf("unexpected Docker endpoint %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if err := json.NewEncoder(w).Encode(response); err != nil {
					t.Errorf("encode Docker response: %v", err)
				}
			})

			containers, images, issues := client.Inventory(t.Context())
			if len(containers) != 500 || len(images) != 500 {
				t.Fatalf("got %d containers and %d images, want 500 of each", len(containers), len(images))
			}
			for i, container := range containers {
				if container.ID != entries[i].ID || container.ImageID != images[i].ID || images[i].ID != "sha256:"+entries[i].ID {
					t.Fatalf("unexpected container or image at index %d: %+v, %+v", i, container, images[i])
				}
			}
			if tt.count == 500 {
				if len(issues) != 0 {
					t.Fatalf("got issues at the limits: %+v", issues)
				}
				return
			}
			const detail = "Omitted running containers beyond the inventory limit of 500 and images referenced only by omitted containers"
			if len(issues) != 1 || issues[0].Scope != "containers" || issues[0].Reason != "unsupported" || issues[0].Detail == nil || *issues[0].Detail != detail {
				t.Fatalf("got issues %+v, want containers/unsupported with detail %q", issues, detail)
			}
		})
	}
}

func TestTransportRejectsNonGET(t *testing.T) {
	client := fakeClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
	})
	for _, method := range []string{http.MethodPost, http.MethodHead, http.MethodDelete} {
		req, err := http.NewRequestWithContext(t.Context(), method, "http://docker/containers/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.http.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "only permits GET") {
			t.Errorf("%s returned %v, want method rejection", method, err)
		}
	}
}

func TestInventoryUnavailable(t *testing.T) {
	t.Setenv("SHIFTSEC_DOCKER_HOST", "unix://"+filepath.Join(t.TempDir(), "missing.sock"))
	containers, images, issues := NewClient().Inventory(t.Context())
	wantIssues := []contract.Issue{{Scope: "containers", Reason: "docker_unavailable"}}
	if containers == nil || len(containers) != 0 || images == nil || len(images) != 0 || !reflect.DeepEqual(issues, wantIssues) {
		t.Fatalf("unexpected unavailable result: %+v, %+v, %+v", containers, images, issues)
	}
}

func TestSubscribeEvents(t *testing.T) {
	client := fakeClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/events" {
			t.Errorf("unexpected Docker endpoint %s", r.URL.Path)
		}
		var filters map[string][]string
		wantFilters := map[string][]string{"type": {"container"}, "event": {"start", "die"}}
		if err := json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters); err != nil || !reflect.DeepEqual(filters, wantFilters) {
			t.Errorf("unexpected event filters: %+v (%v)", filters, err)
		}
		io.WriteString(w, `{"Type":"container","Action":"start","Actor":{"ID":"demo","Attributes":{"secret":"hidden"}}}
{"Type":"container","Action":"pause","Actor":{"ID":"demo"}}
{"Type":"image","Action":"destroy","Actor":{"ID":"image"}}
{"Type":"container","Action":"die","Actor":{"ID":"demo"}}
{"Type":"container","Action":"destroy","Actor":{"ID":"demo"}}
{"Type":"container","Action":"destroy","Actor":{"ID":"already-stopped"}}
`)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var events []Event
	err := client.SubscribeEvents(ctx, func(event Event) {
		events = append(events, event)
	})
	wantEvents := []Event{
		{ContainerID: "demo", Action: "start"},
		{ContainerID: "demo", Action: "die"},
	}
	if !errors.Is(err, io.EOF) || !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("unexpected events or stream result: %+v, %v", events, err)
	}
}

func TestInventoryTextLimits(t *testing.T) {
	boundary := strings.Repeat("\u00e9", 512)
	for _, test := range []struct {
		name      string
		invalid   string
		wantIssue bool
	}{
		{name: "boundary"},
		{name: "overlength", invalid: boundary + "x", wantIssue: true},
		{name: "empty", wantIssue: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			id := strings.Repeat("a", 64)
			badNameID := strings.Repeat("b", 64)
			badRefID := strings.Repeat("c", 64)
			imageID := "sha256:" + strings.Repeat("d", 64)
			startedAt := "2026-12-01T09:12:44Z"
			entries := []map[string]string{{"Id": id}}
			values := []string{"x", boundary}
			if test.wantIssue {
				entries = append(entries, map[string]string{"Id": badNameID}, map[string]string{"Id": badRefID})
				values = append([]string{test.invalid}, values...)
			}
			client := fakeClient(t, func(w http.ResponseWriter, r *http.Request) {
				var payload any
				switch r.URL.Path {
				case "/containers/json":
					payload = entries
				case "/containers/" + id + "/json", "/containers/" + badNameID + "/json", "/containers/" + badRefID + "/json":
					containerID := strings.Split(r.URL.Path, "/")[2]
					name, imageRef := boundary, boundary
					if containerID == badNameID {
						name = test.invalid
					}
					if containerID == badRefID {
						imageRef = test.invalid
					}
					networks := make(map[string]struct{})
					for _, value := range values {
						networks[value] = struct{}{}
					}
					payload = map[string]any{
						"Id":              containerID,
						"Name":            "/" + name,
						"Image":           imageID,
						"Config":          map[string]string{"Image": imageRef},
						"State":           map[string]any{"Running": true, "StartedAt": startedAt},
						"NetworkSettings": map[string]any{"Networks": networks},
					}
				case "/images/" + imageID + "/json":
					payload = map[string]any{"Id": imageID, "RepoTags": values, "RepoDigests": values}
				default:
					t.Errorf("unexpected Docker endpoint %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if err := json.NewEncoder(w).Encode(payload); err != nil {
					t.Errorf("encode Docker response: %v", err)
				}
			})

			containers, images, issues := client.Inventory(t.Context())
			wantValues := []string{"x", boundary}
			if len(containers) != 1 || containers[0].Name != boundary || containers[0].ImageRef != boundary ||
				!slices.Equal(containers[0].Networks, wantValues) {
				t.Fatalf("unexpected containers: %+v", containers)
			}
			if len(images) != 1 || images[0].ID != containers[0].ImageID ||
				!slices.Equal(images[0].RepoTags, wantValues) || !slices.Equal(images[0].RepoDigests, wantValues) {
				t.Fatalf("unexpected images: %+v", images)
			}
			status := "complete"
			if test.wantIssue {
				status = "partial"
				fields := []string{"name", "image_ref", "networks", "repo_tags", "repo_digests"}
				if len(issues) != len(fields) {
					t.Fatalf("got %d issues, want %d", len(issues), len(fields))
				}
				for i, field := range fields {
					issue := issues[i]
					if issue.Scope != "containers" || issue.Reason != "unsupported" || issue.Detail == nil ||
						!strings.Contains(*issue.Detail, "the "+field+" length range") {
						t.Errorf("unexpected issue for %s: %+v", field, issue)
					}
				}
			} else if len(issues) != 0 {
				t.Fatalf("unexpected completeness issues: %+v", issues)
			}
			snapshot := contract.Snapshot{
				SchemaVersion: "0.1.0",
				SnapshotID:    "12345678-1234-1234-1234-123456789abc",
				CollectedAt:   startedAt,
				Trigger:       "startup",
				Collector:     contract.Collector{Version: "0.1.0", OS: "linux", Arch: "amd64"},
				Host:          contract.Host{Hostname: "test", Packages: []contract.Package{}},
				Containers:    containers,
				Images:        images,
				Completeness:  contract.Completeness{Status: status, Issues: issues},
			}
			data, err := json.Marshal(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			if err := contract.Validate(contract.KindSnapshot, data); err != nil {
				t.Fatalf("validate snapshot: %v", err)
			}
		})
	}
}

func TestExportImageUsesRequestDeadline(t *testing.T) {
	client := fakeClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/images/available/get":
			time.Sleep(10 * time.Millisecond)
			io.WriteString(w, "image archive")
		case "/images/stalled/get":
			<-r.Context().Done()
		default:
			t.Errorf("unexpected Docker endpoint %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	inventoryTransport := client.http.Transport.(getOnlyTransport).next.(*http.Transport)
	if inventoryTransport.ResponseHeaderTimeout != responseTimeout {
		t.Fatalf("inventory response-header timeout = %v, want %v", inventoryTransport.ResponseHeaderTimeout, responseTimeout)
	}
	inventoryTransport.ResponseHeaderTimeout = time.Nanosecond

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var archive strings.Builder
	if err := client.ExportImage(ctx, "available", &archive); err != nil || archive.String() != "image archive" {
		t.Fatalf("export returned %q, %v", archive.String(), err)
	}

	stalled, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer stop()
	if err := client.ExportImage(stalled, "stalled", io.Discard); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled export returned %v, want request deadline exceeded", err)
	}
}
