package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

func testBuilder() Builder {
	return Builder{
		Collector: contract.Collector{Version: "0.1.0", OS: "linux", Arch: "amd64"},
		Host: func() (contract.Host, []contract.Issue) {
			return contract.Host{Hostname: "test-host"}, nil
		},
		Inventory: func(context.Context) ([]contract.Container, []contract.Image, []contract.Issue) {
			return nil, nil, nil
		},
	}
}

func TestSnapshotCompleteness(t *testing.T) {
	const imageID = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, status := range []string{"complete", "partial"} {
		t.Run(status, func(t *testing.T) {
			builder := testBuilder()
			builder.Inventory = func(context.Context) ([]contract.Container, []contract.Image, []contract.Issue) {
				return nil, []contract.Image{{ID: imageID, RepoTags: []string{}, RepoDigests: []string{}}}, nil
			}
			builder.Scan = func(_ context.Context, id string) (contract.SBOM, []contract.Package, *contract.Issue) {
				if id != imageID {
					t.Fatalf("scan image = %q", id)
				}
				if status == "partial" {
					return contract.SBOM{Status: "failed"}, nil, &contract.Issue{Scope: "image_packages", Subject: &id, Reason: "timeout"}
				}
				return contract.SBOM{Status: "complete"}, []contract.Package{{Name: "php", Version: "8.4.8", Type: "binary"}}, nil
			}
			var received contract.Snapshot
			now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.FixedZone("UTC+2", 7200))
			id, err := builder.deliver(context.Background(), now, "startup", func(_ context.Context, body []byte) error {
				if err := contract.Validate(contract.KindSnapshot, body); err != nil {
					return err
				}
				return json.Unmarshal(body, &received)
			})
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := uuid.Parse(id)
			if err != nil || parsed.Version() != 4 || parsed.Variant() != uuid.RFC4122 || received.SnapshotID != id {
				t.Fatalf("invalid snapshot ID %q in payload %q", id, received.SnapshotID)
			}
			if received.CollectedAt != "2026-12-01T08:00:00Z" || received.Trigger != "startup" {
				t.Fatalf("unexpected collection time or trigger: %+v", received)
			}
			if received.Completeness.Status != status || (len(received.Completeness.Issues) > 0) != (status == "partial") {
				t.Fatalf("unexpected completeness: %+v", received.Completeness)
			}
			if got := received.Images[0]; (len(got.Packages) > 0) != (status == "complete") {
				t.Fatalf("unexpected image packages: %+v", got)
			}
		})
	}
}

func TestInvalidSnapshotIsLoggedAndNotSent(t *testing.T) {
	builder := testBuilder()
	builder.Collector.Arch = "unsupported"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var logs bytes.Buffer
	sent := false
	loop := &Loop{
		Builder: builder,
		Send: func(context.Context, []byte) error {
			sent = true
			cancel()
			return nil
		},
		Logger: log.New(cancelOnWrite{Writer: &logs, cancel: cancel}, "", 0),
	}
	loop.Run(ctx, nil)
	if sent || loop.LastSnapshotID() != nil || !strings.Contains(logs.String(), "validate snapshot") {
		t.Fatalf("sent = %t, last ID = %v, logs = %q", sent, loop.LastSnapshotID(), logs.String())
	}
}

type cancelOnWrite struct {
	io.Writer
	cancel context.CancelFunc
}

func (w cancelOnWrite) Write(data []byte) (int, error) {
	defer w.cancel()
	return w.Writer.Write(data)
}
