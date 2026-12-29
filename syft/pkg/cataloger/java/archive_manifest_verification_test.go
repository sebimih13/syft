package java

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/pkg"
)

func TestArchiveManifestRepositoryVerification(t *testing.T) {
	const wrappedName = "org.example.wrapper_1.1.0.v20251201.jar"
	const manifest = "Manifest-Version: 1.0\nBundle-SymbolicName: org.example.wrapper;singleton:=true\nBundle-Version: 1.1.0.v20251201\nEclipse-Wrapped-Bundle: org.example:lib:1.1\n\n"
	const canonical = "pkg:maven/org.example/lib@1.1"
	local := archiveFixture(t, map[string]string{
		"META-INF/MANIFEST.MF": manifest,
		"META-INF/ORBIT.SF":    "wrapper signature",
		"Main.class":           "same payload",
	})
	const comment = "upstream ZIP comment"
	rezipped := append(bytes.Clone(local), comment...)
	binary.LittleEndian.PutUint16(rezipped[len(local)-2:], uint16(len(comment)))
	upstream := func(t *testing.T, extras map[string]string) []byte {
		entries := map[string]string{
			"META-INF/MANIFEST.MF":  "Manifest-Version: 1.0\n\n",
			"META-INF/UPSTREAM.RSA": "upstream signature",
			"Main.class":            "same payload",
		}
		for k, v := range extras {
			entries[k] = v
		}
		return archiveFixture(t, entries)
	}
	for _, tc := range []struct {
		name    string
		status  string
		enabled bool
		remote  []byte
	}{
		{"offline", "", false, local},
		{"byte-identical", archiveMatch, true, local},
		{"same entries, different ZIP metadata", archiveZIPEntriesEqual, true, rezipped},
		{"OSGi packaging only", overrideOSGiRepack, true, upstream(t, nil)},
		{"modified class", "", true, upstream(t, map[string]string{"Main.class": "different class bytes"})},
		{"added non-signing metadata", "", true, upstream(t, map[string]string{"META-INF/subdir/SIGN.SF": "a resource"})},
		{"repository miss", "", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assert.Equal(t, "/maven/maven/org/example/lib/1.1/lib-1.1.jar", r.URL.Path)
				if tc.remote == nil {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(tc.remote)
			}))
			defer server.Close()
			cfg := DefaultArchiveCatalogerConfig().WithMavenBaseURL(server.URL + "/maven/maven").WithUseNetworkForArchiveValidation(tc.enabled)
			packages, _ := parseArchiveFixture(t, cfg, wrappedName, local)
			require.Len(t, packages, 1)
			identity := packages[0].Metadata.(pkg.JavaArchive).Identity
			assert.Equal(t, tc.status, identity.RepositoryValidation)
			if !tc.enabled {
				assert.Zero(t, calls.Load())
			} else {
				assert.EqualValues(t, 1, calls.Load())
			}
			if tc.status == "" {
				assert.Equal(t, "pkg:generic/org.example.wrapper@1.1.0.v20251201", packages[0].PURL)
				return
			}
			assert.Equal(t, canonical, packages[0].PURL)
			assert.Equal(t, "lib", packages[0].Name)
			assert.Equal(t, "1.1", packages[0].Version)
			assert.Equal(t, "META-INF/MANIFEST.MF#Eclipse-Wrapped-Bundle", identity.GroupSource)
			assert.Equal(t, "org.example.wrapper", identity.OriginalBundleSymbolicName)
			assert.Equal(t, "1.1.0.v20251201", identity.OriginalBundleVersion)
			require.Len(t, identity.ObservedVersions, 1)
			assert.Equal(t, "1.1.0.v20251201", identity.ObservedVersions[0].Version)
		})
	}
}

func TestArchiveManifestCandidateHints(t *testing.T) {
	for _, tc := range []struct {
		headers     string
		coordinates string
	}{
		{"Eclipse-Wrapped-Bundle: org.apache.lucene:lucene-core:9.11.1\n", "org.apache.lucene:lucene-core:9.11.1"},
		{"Bundle-SymbolicName: org.freemarker.freemarker\nBundle-Version: 2.3.26.stable-incubating\nImplementation-Version: 2.3.26\n", "org.freemarker:freemarker:2.3.26-incubating"},
		{"Maven-Group-Id: a.b\nMaven-Artifact-Id: c\nMaven-Version: 1.2\n", "a.b:c:1.2"},
		{"Implementation-Vendor-Id: org.apache.poi\nImplementation-Version: 3.13\n", ""},
	} {
		manifest, err := parseJavaManifest("test.jar", strings.NewReader("Manifest-Version: 1.0\n"+tc.headers+"\n"))
		require.NoError(t, err)
		got := manifestMavenCandidates(manifest)
		if tc.coordinates == "" {
			assert.Empty(t, got)
			continue
		}
		require.NotEmpty(t, got)
		id := got[0].id
		assert.Equal(t, tc.coordinates, fmt.Sprintf("%s:%s:%s", id.GroupID, id.ArtifactID, id.Version))
	}
	manifest, err := parseJavaManifest("test.jar", strings.NewReader("Manifest-Version: 1.0\nMaven-Group-Id: a.b\nBundle-SymbolicName: a.b.c\nBundle-Version: 1.2\n\n"))
	require.NoError(t, err)
	got := manifestMavenCandidates(manifest)
	require.Len(t, got, 2)
	assert.Equal(t, "a.b.c", got[0].id.ArtifactID)
	assert.Equal(t, "c", got[1].id.ArtifactID)
}

func TestVerificationFingerprintRejectsDuplicateEntries(t *testing.T) {
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for range 2 {
		entry, err := writer.Create("Main.class")
		require.NoError(t, err)
		_, err = entry.Write([]byte("identical payload"))
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	assert.Empty(t, fingerprintArchive(t.Context(), bytes.NewReader(data.Bytes())).SHA256)
}
