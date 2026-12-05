// Package sbom catalogs packages in local Docker images.
package sbom

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

const defaultTimeout = 300 * time.Second

var (
	localImages    = scanner{catalog: catalogImage}
	imageIDPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type result struct {
	sbom     contract.SBOM
	packages []contract.Package
	issue    *contract.Issue
}

type entry struct {
	done   chan struct{}
	result result
}

type scanner struct {
	catalog func(context.Context, string) ([]contract.Package, error)
	cache   sync.Map
}

// Scan returns the SBOM summary, packages and any issue for a local Docker image ID.
func Scan(ctx context.Context, imageID string) (contract.SBOM, []contract.Package, *contract.Issue) {
	if !imageIDPattern.MatchString(imageID) {
		res := failure(imageID, "unsupported", errors.New("expected a full Docker image ID"))
		return res.sbom, res.packages, res.issue
	}
	return localImages.scan(ctx, imageID, configuredTimeout())
}

func configuredTimeout() time.Duration {
	seconds, err := strconv.ParseInt(os.Getenv("SHIFTSEC_SBOM_TIMEOUT"), 10, 64)
	if err != nil || seconds <= 0 || seconds > (1<<63-1)/int64(time.Second) {
		return defaultTimeout
	}
	return time.Duration(seconds) * time.Second
}

func (s *scanner) scan(ctx context.Context, imageID string, timeout time.Duration) (contract.SBOM, []contract.Package, *contract.Issue) {
	value, loaded := s.cache.LoadOrStore(imageID, &entry{done: make(chan struct{})})
	item := value.(*entry)
	if !loaded {
		go func() {
			defer close(item.done)
			item.result = s.collect(imageID, timeout)
		}()
	}

	select {
	case <-item.done:
		res := item.result
		packages := make([]contract.Package, len(res.packages))
		for i, pkg := range res.packages {
			pkg.PURL = copyString(pkg.PURL)
			pkg.Architecture = copyString(pkg.Architecture)
			packages[i] = pkg
		}
		res.sbom.Tool = copyString(res.sbom.Tool)
		if res.issue != nil {
			issue := *res.issue
			issue.Subject = copyString(issue.Subject)
			issue.Detail = copyString(issue.Detail)
			res.issue = &issue
		}
		return res.sbom, packages, res.issue
	case <-ctx.Done():
		res := scanFailure(imageID, ctx.Err())
		return res.sbom, res.packages, res.issue
	}
}

func (s *scanner) collect(imageID string, timeout time.Duration) result {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	results := make(chan result, 1)
	go func() {
		packages, err := s.catalog(ctx, imageID)
		if err != nil {
			results <- scanFailure(imageID, err)
			return
		}
		tool := syftTool
		results <- result{sbom: contract.SBOM{Status: "complete", Tool: &tool}, packages: packages}
	}()

	select {
	case res := <-results:
		if ctx.Err() == nil {
			return res
		}
	case <-ctx.Done():
	}
	return scanFailure(imageID, ctx.Err())
}

func scanFailure(imageID string, err error) result {
	reason := "internal_error"
	if errors.Is(err, context.DeadlineExceeded) {
		reason = "timeout"
	}
	return failure(imageID, reason, err)
}

func failure(imageID, reason string, err error) result {
	tool := syftTool

	detail := []rune(err.Error())
	subject := []rune(imageID)
	issueDetail := string(detail[:min(len(detail), 500)])
	issueSubject := string(subject[:min(len(subject), 512)])
	return result{
		sbom:     contract.SBOM{Status: "failed", Tool: &tool},
		packages: []contract.Package{},
		issue:    &contract.Issue{Scope: "image_packages", Subject: &issueSubject, Reason: reason, Detail: &issueDetail},
	}
}

func copyString(value *string) *string {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}
