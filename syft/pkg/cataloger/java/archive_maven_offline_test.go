package java

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/pkg"
)

func TestArchiveMavenOfflineColdDoesNotRequestOrWrite(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	dir := t.TempDir()
	searchCache := filepath.Join(dir, "search.json")
	repositoryCache := filepath.Join(dir, "repository.json")
	cfg := DefaultArchiveCatalogerConfig().WithMavenOffline(true).WithMavenBaseURL(server.URL+"/maven").
		WithUseNetwork(true).WithUseNetworkForArchiveValidation(true).WithArchiveValidationCache(repositoryCache).
		WithMavenCentralSearch(true, server.URL+"/search", server.URL+"/legacy", searchCache)

	// POI exercises the known-group archive and POM enrichment paths with no cached fingerprints.
	poi := archiveFixture(t, map[string]string{"META-INF/MANIFEST.MF": poiManifest})
	packages, _ := parseArchiveFixture(t, cfg, "poi-3.13-20150929.jar", poi)
	require.Len(t, packages, 2)
	assert.Equal(t, "pkg:maven/org.apache.poi/poi@3.13-20150929", packages[0].PURL)
	assert.Equal(t, "pkg:maven/org.apache.poi/poi@3.13", packages[1].PURL)
	assert.Empty(t, packages[0].Metadata.(pkg.JavaArchive).Identity.RepositoryValidation)

	wrapper := archiveFixture(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nBundle-SymbolicName: org.example.wrapper\nEclipse-Wrapped-Bundle: org.example:lib:1.0\n\n",
		"Main.class":           "payload",
	})
	packages, _ = parseArchiveFixture(t, cfg, "org.example.wrapper_1.0.jar", wrapper)
	require.Len(t, packages, 1)
	assert.Equal(t, "pkg:generic/org.example.wrapper@1.0", packages[0].PURL)
	assert.Empty(t, packages[0].Metadata.(pkg.JavaArchive).Identity.RepositoryValidation)
	assert.Zero(t, calls.Load())
	assert.NoFileExists(t, searchCache)
	assert.NoFileExists(t, repositoryCache)
}

func TestArchiveMavenOfflineUsesEnabledWarmCachesOnly(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	dir := t.TempDir()
	searchCache := filepath.Join(dir, "search.json")
	repositoryCache := filepath.Join(dir, "repository.json")
	base := server.URL + "/maven"
	const canonical = "pkg:maven/org.example/lib@1.0"
	const ordinary = "pkg:generic/lib@1.0"
	ordinaryJAR := archiveFixture(t, map[string]string{"Main.class": "payload"})
	wrapper := archiveFixture(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nBundle-SymbolicName: org.example.wrapper\nEclipse-Wrapped-Bundle: org.example:lib:1.0\n\n",
		"Main.class":           "payload",
	})
	known := archiveFixture(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Vendor-Id: org.example\n\n",
		"Main.class":           "payload",
	})
	searchData := []byte("{\"lib\":{\"1.0\":[\"org.example\"]}}\n")
	require.NoError(t, os.WriteFile(searchCache, searchData, 0o600))
	_, err := updateMavenJSONCache(t.Context(), repositoryCache, "lib", base+"/org/example/lib/1.0/lib-1.0.jar", fingerprintArchive(t.Context(), bytes.NewReader(ordinaryJAR)))
	require.NoError(t, err)
	_, err = updateMavenJSONCache(t.Context(), repositoryCache, "known", base+"/org/example/known/1.0/known-1.0.jar", fingerprintArchive(t.Context(), bytes.NewReader(known)))
	require.NoError(t, err)
	repositoryData, err := os.ReadFile(repositoryCache)
	require.NoError(t, err)

	offline := DefaultArchiveCatalogerConfig().WithMavenOffline(true).WithMavenBaseURL(base).WithArchiveValidationCache(repositoryCache)
	central := offline.WithMavenCentralSearch(true, server.URL+"/search", server.URL+"/legacy", searchCache)
	for _, tc := range []struct {
		label  string
		cfg    ArchiveCatalogerConfig
		jar    []byte
		name   string
		want   string
		status string
	}{
		{"offline alone", offline, ordinaryJAR, "lib-1.0.jar", ordinary, ""},
		{"Central cache", central, ordinaryJAR, "lib-1.0.jar", canonical, archiveMatch},
		{"manifest and repository cache", offline.WithUseNetworkForArchiveValidation(true), wrapper, "org.example.wrapper_1.0.jar", canonical, overrideOSGiRepack},
		{"known GAV digest cache", offline.WithUseNetworkForArchiveValidation(true), known, "known-1.0.jar", "pkg:maven/org.example/known@1.0", archiveMatch},
		{"wrong repository URL", central.WithMavenBaseURL(server.URL + "/other"), ordinaryJAR, "lib-1.0.jar", ordinary, ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			packages, _ := parseArchiveFixture(t, tc.cfg, tc.name, tc.jar)
			require.Len(t, packages, 1)
			assert.Equal(t, tc.want, packages[0].PURL)
			assert.Equal(t, tc.status, packages[0].Metadata.(pkg.JavaArchive).Identity.RepositoryValidation)
		})
	}
	assert.Zero(t, calls.Load())
	actualSearch, err := os.ReadFile(searchCache)
	require.NoError(t, err)
	assert.Equal(t, searchData, actualSearch)
	actualRepository, err := os.ReadFile(repositoryCache)
	require.NoError(t, err)
	assert.Equal(t, repositoryData, actualRepository)
}
