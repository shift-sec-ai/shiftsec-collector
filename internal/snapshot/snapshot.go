// Package snapshot assembles and delivers collector inventory.
package snapshot

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

type Builder struct {
	Collector contract.Collector
	Host      func() (contract.Host, []contract.Issue)
	Inventory func(context.Context) ([]contract.Container, []contract.Image, []contract.Issue)
	Scan      func(context.Context, string) (contract.SBOM, []contract.Package, *contract.Issue)
}

func (b Builder) build(ctx context.Context, collectedAt time.Time, trigger string) (contract.Snapshot, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return contract.Snapshot{}, fmt.Errorf("generate snapshot ID: %w", err)
	}

	host, hostIssues := b.Host()
	containers, images, dockerIssues := b.Inventory(ctx)
	issues := slices.Concat(hostIssues, dockerIssues)
	host.Packages = array(host.Packages)
	images = slices.Clone(images)
	for i := range images {
		if err := ctx.Err(); err != nil {
			return contract.Snapshot{}, err
		}
		summary, packages, issue := b.Scan(ctx, images[i].ID)
		images[i].SBOM = summary
		images[i].Packages = array(packages)
		if issue != nil {
			issues = append(issues, *issue)
		}
	}

	status := "complete"
	if len(issues) > 0 {
		status = "partial"
	}
	return contract.Snapshot{
		SchemaVersion: "0.1.0",
		SnapshotID:    id.String(),
		CollectedAt:   collectedAt.UTC().Format(time.RFC3339),
		Trigger:       trigger,
		Collector:     b.Collector,
		Host:          host,
		Containers:    array(containers),
		Images:        array(images),
		Completeness:  contract.Completeness{Status: status, Issues: array(issues)},
	}, nil
}

func array[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

func (b Builder) deliver(ctx context.Context, collectedAt time.Time, trigger string, send func(context.Context, []byte) error) (string, error) {
	payload, err := b.build(ctx, collectedAt, trigger)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode snapshot: %w", err)
	}
	if err := contract.Validate(contract.KindSnapshot, body); err != nil {
		return "", fmt.Errorf("validate snapshot: %w", err)
	}
	if len(body) > 16<<20 {
		return "", fmt.Errorf("snapshot exceeds the 16 MiB body limit")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := send(ctx, body); err != nil {
		return "", err
	}
	return payload.SnapshotID, nil
}
