package java

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/pkg"
)

func TestMavenCentralDiscoveryVerifiesGroupsAndReusesBothCaches(t *testing.T) {
	const name = "rhino-runtime-1.7.13.jar"
	data := archiveFixture(t, map[string]string{
		"META-INF/MANIFEST.MF":                 "Manifest-Version: 1.0\nBundle-SymbolicName: org.mozilla.rhino-runtime\nBundle-Version: 1.7.13\n\n",
		"org/mozilla/javascript/Context.class": "payload",
	})
	other := archiveFixture(t, map[string]string{"org/mozilla/javascript/Context.class": "different payload"})
	for _, tc := range []struct {
		name      string
		collision bool
		excluded  bool
		wantPURL  string
	}{
		{"one verified group", false, false, "pkg:maven/org.mozilla/rhino-runtime@1.7.13"},
		{"two verified groups are ambiguous", true, false, "pkg:generic/org.mozilla.rhino-runtime@1.7.13"},
		{"excluded artifact still resolves", false, true, "pkg:maven/org.mozilla/rhino-runtime@1.7.13"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch r.URL.Path {
				case "/primary/select":
					assert.Equal(t, `a:"rhino-runtime" AND v:"1.7.13"`, r.URL.Query().Get("q"))
					assert.Equal(t, "gav", r.URL.Query().Get("core"))
					w.WriteHeader(http.StatusBadGateway)
				case "/legacy/select":
					assert.Equal(t, `a:"rhino-runtime" AND v:"1.7.13"`, r.URL.Query().Get("q"))
					_, _ = fmt.Fprint(w, `{"response":{"numFound":2,"docs":[{"g":"org.mozilla","a":"rhino-runtime","v":"1.7.13"},{"g":"com.example","a":"rhino-runtime","v":"1.7.13"}]}}`)
				case "/maven/org/mozilla/rhino-runtime/1.7.13/" + name:
					_, _ = w.Write(data)
				case "/maven/com/example/rhino-runtime/1.7.13/" + name:
					if tc.collision {
						_, _ = w.Write(data)
					} else {
						_, _ = w.Write(other)
					}
				default:
					t.Errorf("unexpected request %s", r.URL)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			searchCache := filepath.Join(dir, "search.json")
			repositoryCache := filepath.Join(dir, "repository.json")
			cfg := DefaultArchiveCatalogerConfig().WithMavenBaseURL(server.URL+"/maven").WithArchiveValidationCache(repositoryCache).
				WithMavenCentralSearch(true, server.URL+"/primary", server.URL+"/legacy", searchCache)
			if tc.excluded {
				cfg = cfg.WithMavenCacheExclusions([]*regexp.Regexp{regexp.MustCompile("^internal-"), regexp.MustCompile("^rhino-")})
			}
			packages, _ := parseArchiveFixture(t, cfg, name, data)
			require.Len(t, packages, 1)
			assert.Equal(t, tc.wantPURL, packages[0].PURL)
			assert.EqualValues(t, 4, calls.Load())
			if tc.excluded {
				assert.NoFileExists(t, searchCache)
				assert.NoFileExists(t, repositoryCache)
				return
			}
			cached, err := os.ReadFile(searchCache)
			require.NoError(t, err)
			var entries map[string]map[string][]string
			require.NoError(t, json.Unmarshal(cached, &entries))
			assert.Equal(t, []string{"com.example", "org.mozilla"}, entries["rhino-runtime"]["1.7.13"])
			if tc.collision {
				return
			}
			identity := packages[0].Metadata.(pkg.JavaArchive).Identity
			assert.Equal(t, archiveMatch, identity.RepositoryValidation)
			assert.Equal(t, "org.mozilla.rhino-runtime", identity.OriginalBundleSymbolicName)
			assert.Contains(t, identity.GroupSource, "Maven Central")

			packages, _ = parseArchiveFixture(t, cfg, name, data)
			require.Len(t, packages, 1)
			assert.Equal(t, tc.wantPURL, packages[0].PURL)
			assert.EqualValues(t, 4, calls.Load(), "warm search and repository caches avoid requests")
		})
	}
}

func TestExcludedMavenCacheMissStaysInMemory(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = fmt.Fprint(w, `{"response":{"numFound":0,"docs":[]}}`)
	}))
	defer server.Close()
	cache := filepath.Join(t.TempDir(), "search.json")
	cfg := DefaultArchiveCatalogerConfig().WithMavenCentralSearch(true, server.URL, server.URL, cache).
		WithMavenCacheExclusions([]*regexp.Regexp{regexp.MustCompile(`^ro\.amiq\.`)})
	search, verifier := newMavenCentralSearcher(cfg), newArchiveVerifier(cfg)
	internal := archiveSearchPair{artifact: "ro.amiq.plugin", version: "1.0"}
	assert.Empty(t, search.groups(t.Context(), verifier, internal))
	assert.Empty(t, search.groups(t.Context(), verifier, archiveSearchPair{artifact: "other", version: "1.0"}))
	assert.Empty(t, search.groups(t.Context(), verifier, internal))
	assert.EqualValues(t, 2, calls.Load(), "excluded misses can still be reused during the scan")
	data, err := os.ReadFile(cache)
	require.NoError(t, err)
	assert.JSONEq(t, `{"other":{"1.0":[]}}`, string(data))
}

func TestMavenCentralNegativeCacheRequiresSuccessfulResponses(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusBadGateway} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(status)
				_, _ = fmt.Fprint(w, `{"response":{"numFound":0,"docs":[]}}`)
			}))
			defer server.Close()
			cache := filepath.Join(t.TempDir(), "search.json")
			cfg := DefaultArchiveCatalogerConfig().WithMavenCentralSearch(true, server.URL+"/primary", server.URL+"/legacy", cache)
			pair := archiveSearchPair{artifact: "example", version: "1.0"}
			for range 2 {
				search := newMavenCentralSearcher(cfg)
				assert.Empty(t, search.groups(t.Context(), newArchiveVerifier(cfg), pair))
			}
			if status == http.StatusOK {
				assert.EqualValues(t, 2, calls.Load())
				data, err := os.ReadFile(cache)
				require.NoError(t, err)
				assert.JSONEq(t, `{"example":{"1.0":[]}}`, string(data))
			} else {
				assert.EqualValues(t, 4, calls.Load())
				assert.NoFileExists(t, cache)
			}
		})
	}
}

func TestMavenCentralRhinoEngineAllowsOnlyManifestBuiltTimeChange(t *testing.T) {
	const manifest = "Manifest-Version: 1.0\r\nImplementation-Title: Mozilla Rhino ScriptEngine\r\nImplementation-Version: 1.7.13\r\nBuilt-Time: 10:27:05\r\n\r\n"
	local := archiveFixture(t, map[string]string{"META-INF/MANIFEST.MF": manifest, "Script.class": "payload"})
	for _, tc := range []struct {
		name      string
		upstream  string
		wantPURL  string
		wantMatch string
	}{
		{"only Built-Time changes", "Manifest-Version: 1.0\r\nImplementation-Version: 1.7.13\r\nBuilt-Time: 10:26:37\r\nImplementation-Title: Mozilla Rhino ScriptEngine\r\n\r\n", "pkg:maven/org.mozilla/rhino-engine@1.7.13", archiveRhinoBuildTimeEqual},
		{"different implementation version", strings.Replace(manifest, "1.7.13", "1.7.14", 1), "pkg:generic/rhino-engine@1.7.13", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := archiveFixture(t, map[string]string{"META-INF/MANIFEST.MF": tc.upstream, "Script.class": "payload"})
			var downloads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/central/select" {
					_, _ = fmt.Fprint(w, `{"response":{"numFound":1,"docs":[{"g":"org.mozilla","a":"rhino-engine","v":"1.7.13"}]}}`)
					return
				}
				downloads.Add(1)
				assert.Equal(t, "/maven/org/mozilla/rhino-engine/1.7.13/rhino-engine-1.7.13.jar", r.URL.Path)
				_, _ = w.Write(upstream)
			}))
			defer server.Close()
			dir := t.TempDir()
			cache := filepath.Join(dir, "repository.json")
			repositoryURL := server.URL + "/maven/org/mozilla/rhino-engine/1.7.13/rhino-engine-1.7.13.jar"
			priorFingerprint := fingerprintArchive(t.Context(), strings.NewReader(string(upstream)))
			require.NotEmpty(t, priorFingerprint.RhinoEngineEntriesV2SHA256)
			priorFingerprint.RhinoEngineEntriesV2SHA256 = ""
			_, err := updateMavenJSONCache(t.Context(), cache, "rhino-engine", repositoryURL, priorFingerprint)
			require.NoError(t, err)
			cfg := DefaultArchiveCatalogerConfig().WithMavenBaseURL(server.URL+"/maven").WithArchiveValidationCache(cache).
				WithMavenCentralSearch(true, server.URL+"/central", server.URL+"/central", filepath.Join(dir, "search.json"))
			packages, _ := parseArchiveFixture(t, cfg, "rhino-engine-1.7.13.jar", local)
			require.Len(t, packages, 1)
			assert.Equal(t, tc.wantPURL, packages[0].PURL)
			assert.Equal(t, tc.wantMatch, packages[0].Metadata.(pkg.JavaArchive).Identity.RepositoryValidation)
			assert.EqualValues(t, 1, downloads.Load(), "older repository fingerprints are refreshed")
			packages, _ = parseArchiveFixture(t, cfg, "rhino-engine-1.7.13.jar", local)
			require.Len(t, packages, 1)
			assert.Equal(t, tc.wantPURL, packages[0].PURL)
			assert.EqualValues(t, 1, downloads.Load(), "updated repository fingerprint is reused")
		})
	}
}
