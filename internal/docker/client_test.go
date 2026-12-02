package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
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
		wantFilters := map[string][]string{"type": {"container"}, "event": {"start", "die", "destroy"}}
		if err := json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters); err != nil || !reflect.DeepEqual(filters, wantFilters) {
			t.Errorf("unexpected event filters: %+v (%v)", filters, err)
		}
		io.WriteString(w, `{"Type":"container","Action":"start","Actor":{"ID":"demo","Attributes":{"secret":"hidden"}}}
{"Type":"container","Action":"pause","Actor":{"ID":"demo"}}
{"Type":"image","Action":"destroy","Actor":{"ID":"image"}}
{"Type":"container","Action":"die","Actor":{"ID":"demo"}}
{"Type":"container","Action":"destroy","Actor":{"ID":"demo"}}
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
		{ContainerID: "demo", Action: "destroy"},
	}
	if !errors.Is(err, io.EOF) || !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("unexpected events or stream result: %+v, %v", events, err)
	}
}
