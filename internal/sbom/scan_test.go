package sbom

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/source/directorysource"
	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

func TestPackageMapping(t *testing.T) {
	s := scanner{catalog: func(ctx context.Context, _ string) ([]contract.Package, error) {
		src, err := directorysource.NewFromPath("testdata/sample")
		if err != nil {
			return nil, err
		}
		defer src.Close()
		return catalogSource(ctx, src)
	}}
	summary, packages, issue := s.scan(t.Context(), "sample", defaultTimeout)
	if issue != nil {
		t.Fatalf("scan failed with %s: %s", issue.Reason, *issue.Detail)
	}
	if summary.Status != "complete" || summary.Tool == nil || !strings.HasPrefix(*summary.Tool, "syft 1.") {
		t.Fatalf("unexpected SBOM: %+v", summary)
	}
	byName := make(map[string]contract.Package)
	for _, entry := range packages {
		byName[entry.Name] = entry
	}
	deb := byName["apache2"]
	if deb.Type != "deb" || deb.Version != "2.4.65-1~deb12u1" || deb.Architecture == nil || *deb.Architecture != "amd64" ||
		deb.PURL == nil || !strings.HasPrefix(*deb.PURL, "pkg:deb/debian/apache2@") {
		t.Errorf("unexpected Debian package: %+v", deb)
	}
	composer := byName["example/library"]
	if composer.Type != "php-composer" || composer.Version != "1.2.3" ||
		composer.PURL == nil || *composer.PURL != "pkg:composer/example/library@1.2.3" {
		t.Errorf("unexpected Composer package: %+v", composer)
	}
	checkSnapshot(t, summary, packages, issue)
}

func TestUnknownPackageType(t *testing.T) {
	mapped := mapPackage(pkg.Package{Type: "unknown-test-type"})
	if mapped.Type != "other" {
		t.Errorf("mapped package type = %q, want other", mapped.Type)
	}
}

func TestMissingImage(t *testing.T) {
	imageID := "sha256:" + strings.Repeat("b", 64)
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIFTSEC_DOCKER_HOST", "unix://"+socket)

	var exports atomic.Int32
	wantRequest := "GET /images/" + imageID + "/get"
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Method + " " + r.RequestURI; got != wantRequest {
			t.Errorf("unexpected Docker request %q, want %q", got, wantRequest)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		exports.Add(1)
		http.NotFound(w, r)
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

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	summary, packages, issue := Scan(ctx, imageID)
	if summary.Status != "failed" || packages == nil || len(packages) != 0 {
		t.Errorf("unexpected result for missing image: %+v, %+v", summary, packages)
	}
	if issue == nil || issue.Scope != "image_packages" || issue.Subject == nil || *issue.Subject != imageID ||
		issue.Detail == nil || !strings.Contains(*issue.Detail, "HTTP 404") {
		t.Errorf("unexpected issue for missing image %s: %+v", imageID, issue)
	}
	if got := exports.Load(); got != 1 {
		t.Errorf("got %d image export requests, want 1", got)
	}
}

func TestTimeoutIsCachedByImageID(t *testing.T) {
	calls := make(chan string, 2)
	s := scanner{catalog: func(ctx context.Context, imageID string) ([]contract.Package, error) {
		calls <- imageID
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	imageID := "sha256:" + strings.Repeat("a", 64)
	for range 2 {
		summary, packages, issue := s.scan(t.Context(), imageID, 20*time.Millisecond)
		if summary.Status != "failed" || summary.Tool == nil || *summary.Tool != syftTool || packages == nil || len(packages) != 0 || issue == nil ||
			issue.Scope != "image_packages" || issue.Reason != "timeout" || issue.Subject == nil || *issue.Subject != imageID {
			t.Fatalf("unexpected timeout result: %+v, %+v, %+v", summary, packages, issue)
		}
		checkSnapshot(t, summary, packages, issue)
	}
	select {
	case id := <-calls:
		if id != imageID {
			t.Fatalf("scanned image %q, want %q", id, imageID)
		}
	default:
		t.Fatal("catalog was never called")
	}
	if len(calls) != 0 {
		t.Fatal("catalog was called again for the same image ID")
	}
}

func checkSnapshot(t *testing.T, summary contract.SBOM, packages []contract.Package, issue *contract.Issue) {
	t.Helper()
	data, err := os.ReadFile("../../contract/0.1.0/examples/inventory-complete.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshot contract.Snapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		t.Fatal(err)
	}
	snapshot.Images[0].SBOM = summary
	snapshot.Images[0].Packages = packages
	if issue != nil {
		snapshot.Images[0].ID = *issue.Subject
		snapshot.Containers[0].ImageID = *issue.Subject
		snapshot.Completeness = contract.Completeness{Status: "partial", Issues: []contract.Issue{*issue}}
	}
	data, err = json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := contract.Validate(contract.KindSnapshot, data); err != nil {
		t.Fatal(err)
	}
}
