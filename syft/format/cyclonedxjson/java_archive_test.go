package cyclonedxjson_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/source/directorysource"
)

func TestCycloneDxJavaArchiveVersionVariants(t *testing.T) {
	const poiPath = "lib/poi-3.13-20150929.jar"
	inner := zipFixture(t, map[string][]byte{
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\nImplementation-Vendor-Id: org.apache.poi\nImplementation-Version: 3.13\nSpecification-Version: 3.13\n\n"),
	})
	outer := zipFixture(t, map[string][]byte{
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\nBundle-SymbolicName: org.example.plugin\nBundle-ClassPath: .," + poiPath + "\n\n"),
		poiPath:                inner,
	})
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "org.example.plugin_1.0.jar"), outer, 0o600))
	encoder, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.EncoderConfig{Version: "1.6"})
	require.NoError(t, err)

	for _, tc := range []struct {
		name  string
		depth int
	}{
		{"java traversal", 0},
		{"generic traversal", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, err := directorysource.NewFromPath(dir)
			require.NoError(t, err)
			defer src.Close()
			cfg := syft.DefaultCreateSBOMConfig().
				WithArchiveConfig(cataloging.DefaultArchiveSearchConfig().WithMaxDepth(tc.depth)).
				WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("java-archive-cataloger"))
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
				assert.Equal(t, "org.apache.poi", c.Group)
				assert.Equal(t, "pkg:maven/org.apache.poi/poi@"+c.Version, c.PURL)
				properties := make(map[string]string)
				for _, p := range c.Properties {
					properties[p.Name] = p.Value
				}
				assert.Equal(t, poiPath, properties["syft:metadata:identity:bundleClassPath"])
				assert.Equal(t, "filename", properties["syft:metadata:identity:artifactSource"])
				assert.Equal(t, "META-INF/MANIFEST.MF#Implementation-Vendor-Id", properties["syft:metadata:identity:groupSource"])
				if c.Version == "3.13" {
					assert.Equal(t, "META-INF/MANIFEST.MF#Implementation-Version", properties["syft:metadata:identity:versionSources:0"])
					assert.Equal(t, "META-INF/MANIFEST.MF#Specification-Version", properties["syft:metadata:identity:versionSources:1"])
				} else {
					assert.Equal(t, "3.13-20150929", c.Version)
					assert.Equal(t, "filename", properties["syft:metadata:identity:versionSources:0"])
				}
			}
			assert.Equal(t, 3, packageCount)
			var nested []string
			for _, dep := range doc.Dependencies {
				if references[dep.Reference] == "pkg:generic/org.example.plugin@1.0" {
					for _, ref := range dep.DependsOn {
						nested = append(nested, references[ref])
					}
				}
			}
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
