package cyclonedxjson_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/pkg/cataloger/java"
	"github.com/anchore/syft/syft/source/directorysource"
)

func TestCycloneDxJavaArchiveVersionVariants(t *testing.T) {
	const poiPath = "lib/poi-3.13-20150929.jar"
	const canonical = "pkg:maven/org.example/replacement@3.0"
	inner := zipFixture(t, map[string][]byte{
		"META-INF/MANIFEST.MF":      []byte("Manifest-Version: 1.0\nBundle-SymbolicName: poi;singleton:=true\nBundle-Version: 3.13\nEclipse-Wrapped-Bundle: org.example:replacement:3.0\nImplementation-Vendor-Id: org.apache.poi\nImplementation-Version: 3.13\nSpecification-Version: 3.13\n\n"),
		"org/apache/poi/Main.class": []byte("payload"),
	})
	outer := zipFixture(t, map[string][]byte{
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\nBundle-SymbolicName: org.example.plugin\nBundle-ClassPath: .," + poiPath + "\n\n"),
		poiPath:                inner,
	})
	digest := fmt.Sprintf("%x", sha256.Sum256(inner))
	overrides, err := java.ParseArchivePURLOverrides(strings.NewReader(fmt.Sprintf(`{%q:%q}`, digest, canonical)))
	require.NoError(t, err)
	repackOverrides, err := java.ParseArchivePURLOverrides(strings.NewReader(fmt.Sprintf(`{%q:{"purl":%q,"matchType":"osgi-repack"}}`, digest, canonical)))
	require.NoError(t, err)
	upstream := zipFixture(t, map[string][]byte{
		"META-INF/MANIFEST.MF":      []byte("Manifest-Version: 1.0\n\n"),
		"org/apache/poi/Main.class": []byte("payload"),
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/maven/maven/org/example/replacement/3.0/replacement-3.0.jar", r.URL.Path)
		_, _ = w.Write(upstream)
	}))
	defer server.Close()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "org.example.plugin_1.0.jar"), outer, 0o600))
	encoder, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.EncoderConfig{Version: "1.6"})
	require.NoError(t, err)

	for _, tc := range []struct {
		name      string
		depth     int
		matchType string
	}{
		{"java traversal", 0, ""},
		{"generic traversal", 3, ""},
		{"java traversal with override", 0, "exact"},
		{"generic traversal with override", 3, "exact"},
		{"java traversal with repack override", 0, "osgi-repack"},
		{"generic traversal with repack override", 3, "osgi-repack"},
		{"java traversal with repository verification", 0, "repository"},
		{"generic traversal with repository verification", 3, "repository"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, err := directorysource.NewFromPath(dir)
			require.NoError(t, err)
			defer src.Close()
			cfg := syft.DefaultCreateSBOMConfig().
				WithArchiveConfig(cataloging.DefaultArchiveSearchConfig().WithMaxDepth(tc.depth)).
				WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("java-archive-cataloger"))
			switch tc.matchType {
			case "exact":
				cfg.Packages.JavaArchive = cfg.Packages.JavaArchive.WithArchivePURLOverrides(overrides)
			case "osgi-repack":
				cfg.Packages.JavaArchive = cfg.Packages.JavaArchive.WithArchivePURLOverrides(repackOverrides)
			case "repository":
				cfg.Packages.JavaArchive = cfg.Packages.JavaArchive.WithMavenBaseURL(server.URL + "/maven/maven").WithUseNetworkForArchiveValidation(true)
			}
			result, err := syft.CreateSBOM(t.Context(), src, cfg)
			require.NoError(t, err)
			var encoded bytes.Buffer
			require.NoError(t, encoder.Encode(&encoded, *result))
			var doc struct {
				SpecVersion string `json:"specVersion"`
				Components  []struct {
					Reference  string `json:"bom-ref"`
					PURL       string `json:"purl"`
					Group      string `json:"group"`
					Version    string `json:"version"`
					Properties []struct{ Name, Value string }
				}
				Dependencies []struct {
					Reference string   `json:"ref"`
					DependsOn []string `json:"dependsOn"`
				}
			}
			require.NoError(t, json.Unmarshal(encoded.Bytes(), &doc))
			assert.Equal(t, "1.6", doc.SpecVersion)
			references := make(map[string]string)
			var packageCount int
			for _, c := range doc.Components {
				assert.NotContains(t, references, c.Reference)
				references[c.Reference] = c.PURL
				if c.PURL == "" {
					continue
				}
				packageCount++
				if c.Group == "" {
					assert.Equal(t, "pkg:generic/org.example.plugin@1.0", c.PURL)
					continue
				}
				properties := make(map[string]string)
				for _, p := range c.Properties {
					properties[p.Name] = p.Value
				}
				assert.Equal(t, poiPath, properties["syft:metadata:identity:bundleClassPath"])
				if tc.matchType != "" {
					assert.Equal(t, canonical, c.PURL)
					assert.Equal(t, "org.example", c.Group)
					assert.Equal(t, "3.0", c.Version)
					if tc.matchType == "repository" {
						assert.Equal(t, "osgi-repack", properties["syft:metadata:identity:repositoryValidation"])
						assert.Equal(t, "META-INF/MANIFEST.MF#Eclipse-Wrapped-Bundle", properties["syft:metadata:identity:groupSource"])
					} else {
						assert.Equal(t, tc.matchType, properties["syft:metadata:identity:overrideMatchType"])
						assert.Equal(t, digest, properties["syft:metadata:identity:overrideSha256"])
					}
					if tc.matchType != "exact" {
						assert.Equal(t, "poi", properties["syft:metadata:identity:originalBundleSymbolicName"])
						assert.Equal(t, "3.13", properties["syft:metadata:identity:originalBundleVersion"])
					}
					assert.Equal(t, "3.13", properties["syft:metadata:identity:observedVersions:1:version"])
					assert.Equal(t, "META-INF/MANIFEST.MF#Specification-Version", properties["syft:metadata:identity:observedVersions:1:sources:2"])
					continue
				}
				assert.Equal(t, "org.apache.poi", c.Group)
				assert.Equal(t, "pkg:maven/org.apache.poi/poi@"+c.Version, c.PURL)
				assert.Equal(t, "META-INF/MANIFEST.MF#Bundle-SymbolicName", properties["syft:metadata:identity:artifactSource"])
				assert.Equal(t, "META-INF/MANIFEST.MF#Implementation-Vendor-Id", properties["syft:metadata:identity:groupSource"])
				if c.Version == "3.13" {
					assert.Equal(t, "META-INF/MANIFEST.MF#Implementation-Version", properties["syft:metadata:identity:versionSources:1"])
					assert.Equal(t, "META-INF/MANIFEST.MF#Specification-Version", properties["syft:metadata:identity:versionSources:2"])
				} else {
					assert.Equal(t, "3.13-20150929", c.Version)
					assert.Equal(t, "filename", properties["syft:metadata:identity:versionSources:0"])
				}
			}
			var nested []string
			for _, dep := range doc.Dependencies {
				if references[dep.Reference] == "pkg:generic/org.example.plugin@1.0" {
					for _, ref := range dep.DependsOn {
						nested = append(nested, references[ref])
					}
				}
			}
			if tc.matchType != "" {
				assert.Equal(t, 2, packageCount)
				assert.Equal(t, []string{canonical}, nested)
				return
			}
			assert.Equal(t, 3, packageCount)
			assert.ElementsMatch(t, []string{"pkg:maven/org.apache.poi/poi@3.13", "pkg:maven/org.apache.poi/poi@3.13-20150929"}, nested)
		})
	}
}

func zipFixture(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for name, contents := range files {
		entry, err := writer.Create(name)
		require.NoError(t, err)
		_, err = entry.Write(contents)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return data.Bytes()
}
