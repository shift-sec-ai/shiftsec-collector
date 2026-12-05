package sbom

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestDockerArchiveReportsPHPRuntime(t *testing.T) {
	t.Run("embedded version", func(t *testing.T) {
		checkPHPArchive(t, "\x00X-Powered-By: PHP/8.4.8\x00", true)
	})
	t.Run("placeholder executable", func(t *testing.T) {
		checkPHPArchive(t, "placeholder", false)
	})
}

func checkPHPArchive(t *testing.T, executable string, wantPHP bool) {
	t.Helper()
	status, err := os.ReadFile("testdata/sample/var/lib/dpkg/status")
	if err != nil {
		t.Fatal(err)
	}
	layer := writeTar(t, fstest.MapFS{
		"usr/local/bin/php":   {Data: []byte(executable), Mode: 0755},
		"var/lib/dpkg/status": {Data: status, Mode: 0644},
	})
	config := fmt.Sprintf(`{"architecture":"amd64","os":"linux","config":{"Env":["PHP_VERSION=9.9.9"]},"rootfs":{"type":"layers","diff_ids":["sha256:%x"]}}`, sha256.Sum256(layer))
	manifest := `[{"Config":"config.json","RepoTags":["example/php:8.4.8"],"Layers":["layer.tar"]}]`
	archive := writeTar(t, fstest.MapFS{
		"config.json":   {Data: []byte(config), Mode: 0644},
		"layer.tar":     {Data: layer, Mode: 0644},
		"manifest.json": {Data: []byte(manifest), Mode: 0644},
	})
	path := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(path, archive, 0600); err != nil {
		t.Fatal(err)
	}

	packages, err := catalogArchive(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	var php, apache bool
	for _, entry := range packages {
		if entry.Name == "php" {
			php = true
			if entry.Type != "binary" || entry.Version != "8.4.8" || entry.PURL == nil || *entry.PURL != "pkg:generic/php@8.4.8" {
				t.Errorf("unexpected PHP package: %+v", entry)
			}
		}
		apache = apache || (entry.Name == "apache2" && entry.Type == "deb")
	}
	if php != wantPHP || !apache {
		t.Fatalf("Docker archive packages must include Apache and PHP presence must be %t: %+v", wantPHP, packages)
	}
}

func writeTar(t *testing.T, files fstest.MapFS) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := tar.NewWriter(&data)
	if err := writer.AddFS(files); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}
