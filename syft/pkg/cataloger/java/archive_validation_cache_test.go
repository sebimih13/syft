package java

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestArchiveValidationCacheReusesAndExtendsJSON(t *testing.T) {
	jar := archiveFixture(t, map[string]string{"Main.class": "payload"})
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(jar)
	}))
	defer server.Close()

	file := filepath.Join(t.TempDir(), "cache.json")
	cfg := DefaultArchiveCatalogerConfig().WithArchiveValidationCache(file)
	zulu := server.URL + "/com/example/zulu/1/zulu-1.jar"
	alpha := server.URL + "/com/example/alpha/1/alpha-1.jar"
	otherVersion := server.URL + "/com/example/zulu/2/zulu-2.jar"

	cold := newArchiveVerifier(cfg)
	fingerprint := cold.repositoryFingerprint(t.Context(), zulu, false)
	require.NotEmpty(t, fingerprint.SHA256)
	require.EqualValues(t, 1, requests.Load())

	warm := newArchiveVerifier(cfg)
	require.Equal(t, fingerprint, warm.repositoryFingerprint(t.Context(), zulu, false))
	require.Equal(t, fingerprint.SHA256, warm.digest(t.Context(), zulu).value)
	require.EqualValues(t, 1, requests.Load())
	require.Equal(t, fingerprint, warm.repositoryFingerprint(t.Context(), otherVersion, false))
	require.Equal(t, fingerprint, cold.repositoryFingerprint(t.Context(), alpha, false))
	require.EqualValues(t, 3, requests.Load())

	content, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Less(t, strings.Index(string(content), `"alpha":`), strings.Index(string(content), `"zulu":`))
	fresh := newArchiveVerifier(cfg)
	for _, repositoryURL := range []string{alpha, zulu, otherVersion} {
		require.Equal(t, fingerprint, fresh.repositoryFingerprint(t.Context(), repositoryURL, false))
	}
	require.EqualValues(t, 3, requests.Load())
}
