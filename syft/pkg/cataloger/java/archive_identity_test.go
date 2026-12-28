package java

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

const poiManifest = "Manifest-Version: 1.0\nImplementation-Vendor-Id: org.apache.poi\nImplementation-Version: 3.13\nSpecification-Version: 3.13\n\n"

func archiveFixture(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for name, contents := range sortedIter(entries) {
		entry, err := writer.Create(name)
		require.NoError(t, err)
		_, err = io.WriteString(entry, contents)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return data.Bytes()
}

func parseArchiveFixture(t *testing.T, cfg ArchiveCatalogerConfig, name string, data []byte) ([]pkg.Package, []artifact.Relationship) {
	t.Helper()
	ctx := pkgtest.Context(t)
	cataloger := NewArchiveCataloger(cfg).(*archiveCataloger)
	p := newGenericArchiveParserAdapter(cataloger.cfg)
	packages, relationships, err := p.processJavaArchive(ctx, file.NewLocationReadCloser(file.NewLocation(name), io.NopCloser(bytes.NewReader(data))), nil)
	require.NoError(t, err)
	return packages, relationships
}

func TestArchiveIdentityPOIVariants(t *testing.T) {
	data := archiveFixture(t, map[string]string{"META-INF/MANIFEST.MF": poiManifest})
	packages, _ := parseArchiveFixture(t, DefaultArchiveCatalogerConfig(), "poi-3.13-20150929.jar", data)
	require.Len(t, packages, 2)
	assert.Equal(t, "pkg:maven/org.apache.poi/poi@3.13-20150929", packages[0].PURL)
	assert.Equal(t, "pkg:maven/org.apache.poi/poi@3.13", packages[1].PURL)
	assert.NotEqual(t, packages[0].ID(), packages[1].ID())
	for _, p := range packages {
		identity := p.Metadata.(pkg.JavaArchive).Identity
		require.NotNil(t, identity)
		assert.Equal(t, "org.apache.poi", identity.GroupID)
		assert.Equal(t, "META-INF/MANIFEST.MF#Implementation-Vendor-Id", identity.GroupSource)
		assert.Equal(t, "filename", identity.ArtifactSource)
	}
	assert.Equal(t, []string{"filename"}, packages[0].Metadata.(pkg.JavaArchive).Identity.VersionSources)
	assert.Equal(t, []string{"META-INF/MANIFEST.MF#Implementation-Version", "META-INF/MANIFEST.MF#Specification-Version"}, packages[1].Metadata.(pkg.JavaArchive).Identity.VersionSources)
}

func TestArchiveIdentityOSGi(t *testing.T) {
	data := archiveFixture(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nBundle-SymbolicName: org.example.bundle;singleton:=true\nImplementation-Vendor-Id: org.example\nBundle-Version: 2.0.0.v20251201\nImplementation-Version: 2.0\nSpecification-Version: 1.9\n\n"})
	packages, _ := parseArchiveFixture(t, DefaultArchiveCatalogerConfig(), "different-2.0.1.jar", data)
	require.Len(t, packages, 4)
	var urls []string
	for _, p := range packages {
		urls = append(urls, p.PURL)
		assert.Equal(t, "META-INF/MANIFEST.MF#Bundle-SymbolicName", p.Metadata.(pkg.JavaArchive).Identity.ArtifactSource)
	}
	assert.ElementsMatch(t, []string{
		"pkg:maven/org.example/org.example.bundle@2.0.1",
		"pkg:maven/org.example/org.example.bundle@2.0.0.v20251201",
		"pkg:maven/org.example/org.example.bundle@2.0",
		"pkg:maven/org.example/org.example.bundle@1.9",
	}, urls)
}

func TestArchiveIdentityEmbeddedPom(t *testing.T) {
	const pom = "META-INF/maven/org.example/demo/"
	const props = "groupId=org.example\nartifactId=demo\nversion=1.2\n"
	const xml = `<project><groupId>org.example</groupId><artifactId>demo</artifactId><version>1.3</version></project>`
	for _, test := range []struct {
		name    string
		entries map[string]string
		version string
		source  string
	}{
		{"manifestless properties", map[string]string{pom + "pom.properties": props}, "1.2", pom + "pom.properties#version"},
		{"manifestless XML", map[string]string{pom + "pom.xml": xml}, "1.3", pom + "pom.xml#version"},
		{"properties win over XML and manifest", map[string]string{pom + "pom.properties": props, pom + "pom.xml": xml, "META-INF/MANIFEST.MF": poiManifest}, "1.2", pom + "pom.properties#version"},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := archiveFixture(t, test.entries)
			packages, _ := parseArchiveFixture(t, DefaultArchiveCatalogerConfig(), "demo-2.0.jar", data)
			require.Len(t, packages, 1)
			assert.Equal(t, "pkg:maven/org.example/demo@"+test.version, packages[0].PURL)
			identity := packages[0].Metadata.(pkg.JavaArchive).Identity
			assert.Equal(t, []string{test.source}, identity.VersionSources)
			assert.Equal(t, "org.example", identity.GroupID)
		})
	}
}

func TestArchiveIdentityNoReliableGroup(t *testing.T) {
	for _, test := range []struct {
		name           string
		entries        map[string]string
		groupCandidate string
	}{
		{"manifestless", map[string]string{"Example.class": "class"}, ""},
		{"class package is weak", map[string]string{"com/example/Example.class": "class"}, "com.example"},
		{"shaded packages disagree", map[string]string{"com/example/Example.class": "class", "org/example/Shaded.class": "class"}, ""},
		{"vendor display name is weak", map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Vendor: Example Co.\nMain-Class: com.example.Example\n\n"}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := archiveFixture(t, test.entries)
			packages, _ := parseArchiveFixture(t, DefaultArchiveCatalogerConfig(), "unknown-42.1.jar", data)
			require.Len(t, packages, 1)
			assert.Equal(t, "pkg:generic/unknown@42.1", packages[0].PURL)
			identity := packages[0].Metadata.(pkg.JavaArchive).Identity
			assert.Empty(t, identity.GroupID)
			assert.Equal(t, test.groupCandidate, identity.GroupCandidate)
		})
	}
}

func TestArchiveIdentityNested(t *testing.T) {
	inner := archiveFixture(t, map[string]string{"META-INF/MANIFEST.MF": poiManifest})
	outer := archiveFixture(t, map[string]string{
		"META-INF/MANIFEST.MF":       "Manifest-Version: 1.0\nBundle-SymbolicName: org.example.plugin\nBundle-ClassPath: .,libs/poi-3.13-20150929.jar;note=\"a,b\"\n\n",
		"libs/poi-3.13-20150929.jar": string(inner),
		"libs/unlisted-1.0.jar":      string(archiveFixture(t, map[string]string{"Example.class": "class"})),
	})
	packages, relationships := parseArchiveFixture(t, DefaultArchiveCatalogerConfig(), "org.example.plugin_1.0.jar", outer)
	require.Len(t, packages, 4)
	require.Len(t, relationships, 3)
	for _, p := range packages[1:] {
		metadata := p.Metadata.(pkg.JavaArchive)
		require.NotNil(t, metadata.Parent)
		assert.Equal(t, packages[0].ID(), metadata.Parent.ID())
		if p.Name == "poi" {
			assert.Equal(t, "libs/poi-3.13-20150929.jar", metadata.Identity.BundleClassPath)
			assert.Equal(t, "org.example.plugin_1.0.jar:libs/poi-3.13-20150929.jar", metadata.VirtualPath)
		} else {
			assert.Empty(t, metadata.Identity.BundleClassPath)
		}
	}
}

func TestArchiveIdentityMavenValidation(t *testing.T) {
	data := archiveFixture(t, map[string]string{"org/example/Demo.class": "class"})
	for _, test := range []struct {
		name       string
		enabled    bool
		statusCode int
		sameBytes  bool
		status     string
		purl       string
	}{
		{"offline by default", false, http.StatusOK, true, "", "pkg:generic/demo@2.0"},
		{"byte match confirms class group", true, http.StatusOK, true, archiveMatch, "pkg:maven/org.example/demo@2.0"},
		{"different bytes don't confirm", true, http.StatusOK, false, archiveMismatch, "pkg:generic/demo@2.0"},
		{"missing coordinates", true, http.StatusNotFound, false, archiveNotFound, "pkg:generic/demo@2.0"},
		{"repository error", true, http.StatusInternalServerError, false, archiveUnavailable, "pkg:generic/demo@2.0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, "/maven/maven/org/example/demo/2.0/demo-2.0.jar", r.URL.Path)
				w.WriteHeader(test.statusCode)
				if test.sameBytes {
					_, _ = w.Write(data)
				}
			}))
			defer server.Close()
			cfg := DefaultArchiveCatalogerConfig().WithMavenBaseURL(server.URL + "/maven/maven").WithUseNetworkForArchiveValidation(test.enabled)
			packages, _ := parseArchiveFixture(t, cfg, "demo-2.0.jar", data)
			require.Len(t, packages, 1)
			assert.Equal(t, test.purl, packages[0].PURL)
			assert.Equal(t, test.status, packages[0].Metadata.(pkg.JavaArchive).Identity.RepositoryValidation)
			if test.enabled {
				assert.EqualValues(t, 1, calls.Load())
			} else {
				assert.Zero(t, calls.Load())
			}
		})
	}
}

func TestArchiveIdentityRenamedOSGiUsesItsOwnPom(t *testing.T) {
	data := archiveFixture(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nBundle-SymbolicName: com.example.osgi\nBundle-Name: Example Core\nBundle-Version: 2.0\nImplementation-Version: 2.0\n\n",
		"META-INF/maven/com.example/example-core/pom.properties": "groupId=com.example\nartifactId=example-core\nversion=2.0\n",
		"META-INF/maven/com.example/helper/pom.properties":       "groupId=com.example\nartifactId=helper\nversion=2.0\n",
	})
	packages, relationships := parseArchiveFixture(t, DefaultArchiveCatalogerConfig(), "com.example.osgi_2.0.0.jar", data)
	require.Len(t, packages, 2)
	assert.Equal(t, "pkg:maven/com.example/example-core@2.0", packages[0].PURL)
	assert.Equal(t, "com.example.osgi_2.0.0.jar", packages[0].Metadata.(pkg.JavaArchive).VirtualPath)
	assert.Equal(t, "pkg:maven/com.example/helper@2.0", packages[1].PURL)
	require.Len(t, relationships, 1)
	assert.Equal(t, packages[0].ID(), relationships[0].To.ID())
	assert.Equal(t, packages[1].ID(), relationships[0].From.ID())
}

func TestArchiveIdentityMavenValidationPreservesObservedVersions(t *testing.T) {
	data := archiveFixture(t, map[string]string{"META-INF/MANIFEST.MF": poiManifest})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/maven/maven/org/apache/poi/poi/3.13/poi-3.13.jar":
			_, _ = w.Write(data)
		case "/maven/maven/org/apache/poi/poi/3.13-20150929/poi-3.13-20150929.jar":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected Maven request: %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	cfg := DefaultArchiveCatalogerConfig().WithMavenBaseURL(server.URL + "/maven/maven").WithUseNetworkForArchiveValidation(true)
	packages, _ := parseArchiveFixture(t, cfg, "poi-3.13-20150929.jar", data)
	require.Len(t, packages, 2)
	assert.Equal(t, "pkg:maven/org.apache.poi/poi@3.13-20150929", packages[0].PURL)
	assert.Equal(t, archiveNotFound, packages[0].Metadata.(pkg.JavaArchive).Identity.RepositoryValidation)
	assert.Equal(t, "pkg:maven/org.apache.poi/poi@3.13", packages[1].PURL)
	assert.Equal(t, archiveMatch, packages[1].Metadata.(pkg.JavaArchive).Identity.RepositoryValidation)
}
