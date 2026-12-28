package java

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/anchore/syft/internal"
	intFile "github.com/anchore/syft/internal/file"
	"github.com/anchore/syft/syft/file"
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
	client       http.Client
	results      sync.Map
}

type repositoryDigest struct {
	value  string
	status string
}

var mavenCoordinate = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+~-]*$`)

func newArchiveVerifier(cfg ArchiveCatalogerConfig) *archiveVerifier {
	return &archiveVerifier{
		repositories: cfg.mavenConfig().Repositories,
		client:       http.Client{Timeout: 4 * time.Second},
	}
}

func (v *archiveVerifier) verify(ctx context.Context, digests []file.Digest, group, artifact, version string) string {
	if v == nil || !mavenCoordinate.MatchString(group) || !mavenCoordinate.MatchString(artifact) || !mavenCoordinate.MatchString(version) || strings.HasSuffix(version, "-SNAPSHOT") {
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

	groupPath := strings.Split(group, ".")
	for _, segment := range groupPath {
		if segment == "" {
			return ""
		}
	}
	parts := append(groupPath, artifact, version, artifact+"-"+version+".jar")
	status := archiveNotFound
	for _, repository := range v.repositories {
		base, err := url.Parse(strings.TrimSpace(repository))
		if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
			continue
		}
		result := v.digest(ctx, base.JoinPath(parts...).String())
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

func (v *archiveVerifier) digest(ctx context.Context, requestURL string) repositoryDigest {
	if previous, ok := v.results.Load(requestURL); ok {
		return previous.(repositoryDigest)
	}
	result := v.fetchDigest(ctx, requestURL)
	if result.status != archiveUnavailable {
		v.results.Store(requestURL, result)
	}
	return result
}

func (v *archiveVerifier) fetchDigest(ctx context.Context, requestURL string) repositoryDigest {
	unavailable := repositoryDigest{status: archiveUnavailable}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return unavailable
	}
	resp, err := v.client.Do(req)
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
