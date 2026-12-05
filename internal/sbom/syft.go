package sbom

import (
	"context"
	"errors"
	"fmt"
	"os"
	"unicode/utf8"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/source"
	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
	"github.com/shift-sec-ai/shiftsec-collector/internal/docker"
	_ "modernc.org/sqlite" // Registers the SQLite driver used by the RPM cataloger.
)

// Keep this version in sync with the Syft module in go.mod.
const syftTool = "syft 1.33.0"

func catalogImage(ctx context.Context, imageID string) ([]contract.Package, error) {
	archive, err := os.CreateTemp("", "shiftsec-image-*.tar")
	if err != nil {
		return nil, fmt.Errorf("create image archive: %w", err)
	}
	defer os.Remove(archive.Name())
	exportErr := docker.NewClient().ExportImage(ctx, imageID, archive)
	if err := errors.Join(exportErr, archive.Close()); err != nil {
		return nil, err
	}
	return catalogArchive(ctx, archive.Name())
}

func catalogArchive(ctx context.Context, path string) ([]contract.Package, error) {
	src, err := syft.GetSource(ctx, path, syft.DefaultGetSourceConfig().WithSources("docker-archive"))
	if err != nil {
		return nil, fmt.Errorf("open Syft Docker archive: %w", err)
	}
	defer src.Close()
	return catalogSource(ctx, src)
}

func catalogSource(ctx context.Context, src source.Source) ([]contract.Package, error) {
	document, err := syft.CreateSBOM(ctx, src, syft.DefaultCreateSBOMConfig())
	if err != nil {
		return nil, fmt.Errorf("catalog packages with Syft: %w", err)
	}

	packages := []contract.Package{}
	for _, entry := range document.Artifacts.Packages.Sorted() {
		packages = append(packages, mapPackage(entry))
	}
	if len(packages) > 20000 {
		return nil, errors.New("package count exceeds the contract limit of 20000")
	}
	for _, entry := range packages {
		if entry.Name == "" || entry.Version == "" || utf8.RuneCountInString(entry.Name) > 512 || utf8.RuneCountInString(entry.Version) > 512 {
			return nil, fmt.Errorf("package %q has a name or version outside the contract limits", entry.Name)
		}
	}
	return packages, nil
}

func mapPackage(entry pkg.Package) contract.Package {
	var architecture string
	switch metadata := entry.Metadata.(type) {
	case pkg.DpkgDBEntry:
		architecture = metadata.Architecture
	case pkg.ApkDBEntry:
		architecture = metadata.Architecture
	case pkg.RpmDBEntry:
		architecture = metadata.Arch
	}
	// Report the PHP CLI runtime under the name used by inventory consumers.
	if entry.FoundBy == "php-interpreter-cataloger" && entry.Name == "php-cli" && entry.Type == pkg.BinaryPkg {
		entry.Name = "php"
		entry.PURL = "pkg:generic/php@" + entry.Version
	}
	return contract.Package{
		Name:         entry.Name,
		Version:      entry.Version,
		Type:         packageType(string(entry.Type)),
		PURL:         optionalText(entry.PURL, 1024),
		Architecture: optionalText(architecture, 32),
	}
}

func packageType(value string) string {
	switch value {
	case "deb", "apk", "rpm", "binary", "php-composer", "npm", "python", "go-module", "java-archive":
		return value
	default:
		return "other"
	}
}

func optionalText(value string, maxLength int) *string {
	if value == "" || utf8.RuneCountInString(value) > maxLength {
		return nil
	}
	return &value
}
