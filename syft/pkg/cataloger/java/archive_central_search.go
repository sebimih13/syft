package java

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/java/internal/maven"
)

const (
	defaultCentralSearchURL       = "https://central.sonatype.com/solrsearch"
	defaultCentralLegacySearchURL = "https://search.maven.org/solrsearch"
	maxCentralSearchPairs         = 8
	maxCentralSearchRows          = 20
	maxCentralSearchResponse      = 1 << 20
)

type mavenCentralSearcher struct {
	endpoints  []string
	cachePath  string
	mu         sync.Mutex
	entries    map[string]map[string][]string
	exclusions []*regexp.Regexp
}

func newMavenCentralSearcher(cfg ArchiveCatalogerConfig) *mavenCentralSearcher {
	endpoints := []string{cfg.MavenCentralSearchURL, cfg.MavenCentralLegacySearchURL}
	if endpoints[0] == "" {
		endpoints[0] = defaultCentralSearchURL
	}
	if endpoints[1] == "" {
		endpoints[1] = defaultCentralLegacySearchURL
	}
	search := &mavenCentralSearcher{endpoints: slices.Compact(endpoints), cachePath: cfg.MavenCentralSearchCache, exclusions: cfg.mavenCacheExclusions, entries: make(map[string]map[string][]string)}
	if search.cachePath != "" {
		entries, err := readMavenJSONCache[[]string](search.cachePath)
		if err != nil {
			log.Warnf("unable to read Maven Central search cache %q: %v", search.cachePath, err)
			search.cachePath = ""
		} else {
			search.entries = entries
		}
	}
	return search
}

type archiveSearchPair struct {
	artifact string
	version  string
}

func validCentralGroups(pair archiveSearchPair, groups []string) bool {
	if groups == nil || len(groups) > maxCentralSearchRows {
		return false
	}
	for _, group := range groups {
		if !usableRepositoryID(maven.NewID(group, pair.artifact, pair.version)) {
			return false
		}
	}
	return true
}

func (s *mavenCentralSearcher) groups(ctx context.Context, verifier *archiveVerifier, pair archiveSearchPair) []string {
	s.mu.Lock()
	cached := s.entries[pair.artifact][pair.version]
	s.mu.Unlock()
	if validCentralGroups(pair, cached) {
		return cached
	}

	if verifier.offline {
		return nil
	}

	allAnswered := true
	var groups []string
	for _, endpoint := range s.endpoints {
		var ok bool
		groups, ok = queryCentral(ctx, verifier, endpoint, pair)
		allAnswered = allAnswered && ok
		if len(groups) > 0 {
			break
		}
	}
	if len(groups) == 0 && !allAnswered {
		return nil
	}
	if groups == nil {
		groups = []string{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cachePath != "" && !excludedFromMavenCache(pair.artifact, s.exclusions) {
		if _, err := updateMavenJSONCache(ctx, s.cachePath, pair.artifact, pair.version, groups); err != nil {
			log.Warnf("unable to update Maven Central search cache %q: %v", s.cachePath, err)
		}
	}
	if s.entries[pair.artifact] == nil {
		s.entries[pair.artifact] = make(map[string][]string)
	}
	s.entries[pair.artifact][pair.version] = groups
	return groups
}

func queryCentral(ctx context.Context, verifier *archiveVerifier, endpoint string, pair archiveSearchPair) ([]string, bool) {
	base, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || base.Host == "" || base.Fragment != "" || (base.Scheme != "http" && base.Scheme != "https") {
		return nil, false
	}
	request := base.JoinPath("select")
	query := request.Query()
	query.Set("q", fmt.Sprintf("a:%q AND v:%q", pair.artifact, pair.version))
	query.Set("core", "gav")
	query.Set("rows", fmt.Sprint(maxCentralSearchRows))
	query.Set("wt", "json")
	request.RawQuery = query.Encode()
	resp, err := verifier.get(ctx, request.String())
	if err != nil {
		return nil, false
	}
	defer internal.CloseAndLogError(resp.Body, "Maven Central search response")
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxCentralSearchResponse {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCentralSearchResponse+1))
	if err != nil || len(data) > maxCentralSearchResponse {
		return nil, false
	}
	var result struct {
		Response struct {
			NumFound *int `json:"numFound"`
			Docs     []struct {
				Group    string `json:"g"`
				Artifact string `json:"a"`
				Version  string `json:"v"`
			} `json:"docs"`
		} `json:"response"`
	}
	if err := json.Unmarshal(data, &result); err != nil || result.Response.NumFound == nil || result.Response.Docs == nil ||
		*result.Response.NumFound != len(result.Response.Docs) || len(result.Response.Docs) > maxCentralSearchRows {
		return nil, false
	}
	groups := make([]string, 0, len(result.Response.Docs))
	for _, doc := range result.Response.Docs {
		if doc.Artifact != pair.artifact || doc.Version != pair.version || !usableRepositoryID(maven.NewID(doc.Group, pair.artifact, pair.version)) {
			return nil, false
		}
		groups = append(groups, doc.Group)
	}
	slices.Sort(groups)
	return slices.Compact(groups), true
}

func (j *archiveParser) centralSearchPairs(ctx context.Context, manifest *pkg.JavaManifest, pomArtifact, pomVersion string) []archiveSearchPair {
	var pairs []archiveSearchPair
	add := func(artifact, version string) {
		pair := archiveSearchPair{artifact: artifact, version: version}
		if len(pairs) < maxCentralSearchPairs && usableRepositoryID(maven.NewID("candidate", artifact, version)) && !slices.Contains(pairs, pair) {
			pairs = append(pairs, pair)
		}
	}
	add(pomArtifact, pomVersion)
	add(j.fileInfo.name, j.fileInfo.version)
	var explicitArtifact, explicitVersion string
	if manifest != nil {
		explicitArtifact, _ = mainCoordinateHeader(manifest, "Maven-ArtifactId", "Maven-Artifact-Id", "Artifact-Id", "Implementation-Artifact-Id")
		explicitVersion = manifest.Main.MustGet("Maven-Version")
	}
	add(explicitArtifact, explicitVersion)
	bundle := bundleSymbolicName(manifest)
	if j.fileInfo.name != "" && strings.HasSuffix(bundle, "."+j.fileInfo.name) {
		bundle = j.fileInfo.name
	}
	for _, observed := range j.fallbackArchiveVersions(ctx, manifest) {
		for _, artifact := range []string{pomArtifact, explicitArtifact, j.fileInfo.name, bundle} {
			add(artifact, observed.value)
		}
	}
	return pairs
}

func (j *archiveParser) verifyCentralMaven(ctx context.Context, manifest *pkg.JavaManifest, pomArtifact, pomVersion string) verifiedManifestMaven {
	search, verifier := j.cfg.centralSearcher, j.cfg.archiveVerifier
	if search == nil || verifier == nil || !strings.EqualFold(j.fileInfo.extension(), "jar") {
		return verifiedManifestMaven{}
	}
	// Strong local manifest groups already have their own repository validation path.
	if group, _ := manifestGroup(manifest); group != "" {
		return verifiedManifestMaven{}
	}
	pairs := j.centralSearchPairs(ctx, manifest, pomArtifact, pomVersion)
	if len(pairs) == 0 {
		return verifiedManifestMaven{}
	}
	local := j.localFingerprint(ctx)
	if local.SHA256 == "" {
		return verifiedManifestMaven{}
	}
	var result verifiedManifestMaven
	var checked int
	for _, pair := range pairs {
		groups := search.groups(ctx, verifier, pair)
		for _, group := range groups {
			checked++
			if checked > maxCentralSearchRows {
				return verifiedManifestMaven{}
			}
			id := maven.NewID(group, pair.artifact, pair.version)
			match := verifier.verifyManifestCandidate(ctx, id, local, bundleSymbolicName(manifest) != "")
			if match == "" || (result.match != "" && result.candidate.id == id) {
				continue
			}
			if result.match != "" {
				return verifiedManifestMaven{}
			}
			const source = "Maven Central artifact/version search, verified against Maven repository"
			result = verifiedManifestMaven{candidate: manifestMavenCandidate{id: id, source: source, versionSource: source}, match: match}
		}
	}
	return result
}
