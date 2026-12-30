package java

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/anchore/syft/internal"
	intFile "github.com/anchore/syft/internal/file"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg/cataloger/java/internal/maven"
)

const (
	archiveMatch       = "match"
	archiveMismatch    = "mismatch"
	archiveNotFound    = "not-found"
	archiveUnavailable = "unavailable"
)

// Cache repository results for the life of the cataloger, including misses, for repeated GAVs.
type archiveVerifier struct {
	repositories []string
	offline      bool
	client       http.Client
	results      sync.Map
	fingerprints sync.Map
	cache        *archiveValidationCache
}

type repositoryDigest struct {
	value  string
	status string
}

var mavenCoordinate = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+~-]*$`)

func newArchiveVerifier(cfg ArchiveCatalogerConfig) *archiveVerifier {
	return &archiveVerifier{
		repositories: cfg.mavenConfig().Repositories,
		offline:      cfg.MavenOffline,
		client:       http.Client{Timeout: 4 * time.Second},
		cache:        newArchiveValidationCache(cfg.ArchiveValidationCache, cfg.mavenCacheExclusions),
	}
}

func (v *archiveVerifier) verify(ctx context.Context, digests []file.Digest, group, artifact, version string) string {
	id := maven.NewID(group, artifact, version)
	if v == nil || !usableRepositoryID(id) {
		return ""
	}
	var archiveDigest string
	for _, d := range digests {
		if d.Algorithm == "sha256" {
			archiveDigest = d.Value
			break
		}
	}
	if archiveDigest == "" {
		return ""
	}

	status := ""
	if !v.offline {
		status = archiveNotFound
	}
	for _, requestURL := range v.repositoryURLs(id) {
		result := v.digest(ctx, requestURL)
		switch {
		case result.value == archiveDigest:
			return archiveMatch
		case result.value != "":
			status = archiveMismatch
		case result.status == archiveUnavailable && status != archiveMismatch:
			status = archiveUnavailable
		}
	}
	return status
}

func usableRepositoryID(id maven.ID) bool {
	return mavenCoordinate.MatchString(id.GroupID) && !strings.Contains(id.GroupID, "..") && !strings.HasSuffix(id.GroupID, ".") &&
		mavenCoordinate.MatchString(id.ArtifactID) && mavenCoordinate.MatchString(id.Version) && !strings.HasSuffix(id.Version, "-SNAPSHOT")
}

func (v *archiveVerifier) repositoryURLs(id maven.ID) []string {
	parts := append(strings.Split(id.GroupID, "."), id.ArtifactID, id.Version, id.ArtifactID+"-"+id.Version+".jar")
	var urls []string
	for _, repository := range v.repositories {
		base, err := url.Parse(strings.TrimSpace(repository))
		if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
			continue
		}
		urls = append(urls, base.JoinPath(parts...).String())
	}
	return urls
}

func (v *archiveVerifier) get(ctx context.Context, requestURL string) (*http.Response, error) {
	if v.offline {
		return nil, errors.New("Maven network requests are disabled")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, err
	}
	return v.client.Do(req)
}

func (v *archiveVerifier) digest(ctx context.Context, requestURL string) repositoryDigest {
	if previous, ok := v.results.Load(requestURL); ok {
		return previous.(repositoryDigest)
	}
	if v.cache != nil {
		v.repositoryFingerprint(ctx, requestURL, false)
		if previous, ok := v.results.Load(requestURL); ok {
			return previous.(repositoryDigest)
		}
	}
	if v.offline {
		return repositoryDigest{}
	}
	result := v.fetchDigest(ctx, requestURL)
	if result.status != archiveUnavailable {
		v.results.Store(requestURL, result)
	}
	if result.value != "" {
		v.cache.put(ctx, requestURL, archiveFingerprint{SHA256: result.value})
	}
	return result
}

func (v *archiveVerifier) fetchDigest(ctx context.Context, requestURL string) repositoryDigest {
	unavailable := repositoryDigest{status: archiveUnavailable}
	resp, err := v.get(ctx, requestURL)
	if err != nil {
		return unavailable
	}
	defer internal.CloseAndLogError(resp.Body, "Maven archive response")
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusGone:
		return repositoryDigest{status: archiveNotFound}
	case http.StatusOK:
		hash := sha256.New()
		if err := intFile.SafeCopy(hash, resp.Body); err == nil {
			return repositoryDigest{value: hex.EncodeToString(hash.Sum(nil))}
		}
	}
	return unavailable
}
