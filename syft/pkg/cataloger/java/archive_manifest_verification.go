package java

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/java/internal/maven"
)

const (
	maxVerificationJARBytes      = 64 << 20
	maxVerificationExpandedBytes = 128 << 20
	maxVerificationEntries       = 16384
	maxManifestCandidates        = 8
	archiveZIPEntriesEqual       = "zip-entries-equal"
)

var (
	orbitRelease           = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)\.v[0-9][A-Za-z0-9_-]*$`)
	freeMarkerOrbitRelease = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)\.stable-incubating$`)
	archiveSigningEntry    = regexp.MustCompile(`(?i)^META-INF/(?:[A-Z0-9_-]+\.(?:SF|RSA|DSA|EC)|SIG-[A-Z0-9_-]+(?:\.[A-Z0-9]{1,3})?)$`)
)

var manifestMavenAliases = map[string][2]string{
	"org.apache.xerces":         {"xerces", "xercesImpl"},
	"org.apache.xml.resolver":   {"xml-resolver", "xml-resolver"},
	"org.apache.xml.serializer": {"xalan", "serializer"},
	"javax.xml":                 {"xml-apis", "xml-apis"},
	"org.freemarker.freemarker": {"org.freemarker", "freemarker"},
}

type manifestMavenCandidate struct {
	id            maven.ID
	source        string
	versionSource string
}

func manifestMavenCandidates(manifest *pkg.JavaManifest) []manifestMavenCandidate {
	if manifest == nil {
		return nil
	}
	if parts := strings.Split(manifest.Main.MustGet("Eclipse-Wrapped-Bundle"), ":"); len(parts) == 3 {
		id := maven.NewID(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]))
		if usableRepositoryID(id) {
			return []manifestMavenCandidate{{id: id, source: manifestEvidence("Eclipse-Wrapped-Bundle"), versionSource: manifestEvidence("Eclipse-Wrapped-Bundle")}}
		}
	}

	bundle := bundleSymbolicName(manifest)
	group, groupHeader := mainCoordinateHeader(manifest, "Maven-GroupId", "Maven-Group-Id", "Group-Id", "Implementation-Group-Id")
	artifact, artifactHeader := mainCoordinateHeader(manifest, "Maven-ArtifactId", "Maven-Artifact-Id", "Artifact-Id", "Implementation-Artifact-Id")
	if group == "" {
		vendor, vendorHeader := mainCoordinateHeader(manifest, "Implementation-Vendor-Id", "Specification-Vendor-Id")
		if artifact != "" || (vendor != "" && strings.HasPrefix(bundle, vendor+".")) {
			group, groupHeader = vendor, vendorHeader
		}
	}
	if group != "" && artifact == "" && mavenCoordinate.MatchString(bundle) {
		artifact, artifactHeader = bundle, "Bundle-SymbolicName"
	}
	var candidates []manifestMavenCandidate
	add := func(group, artifact, version, source, versionSource string) {
		id := maven.NewID(group, artifact, version)
		if !usableRepositoryID(id) || len(candidates) >= maxManifestCandidates || slices.ContainsFunc(candidates, func(c manifestMavenCandidate) bool { return c.id == id }) {
			return
		}
		candidates = append(candidates, manifestMavenCandidate{id: id, source: source, versionSource: versionSource})
	}
	versions := manifestCandidateVersions(manifest)
	if group != "" && artifact != "" {
		for _, version := range versions {
			source := manifestEvidence(groupHeader) + " + " + manifestEvidence(artifactHeader)
			add(group, artifact, version.value, source, version.sources[0])
			if suffix, ok := strings.CutPrefix(bundle, group+"."); artifactHeader == "Bundle-SymbolicName" && ok && suffix != "" {
				add(group, suffix, version.value, source+" (artifact suffix)", version.sources[0])
			}
		}
	}
	if alias, ok := manifestMavenAliases[bundle]; ok {
		source := manifestEvidence("Bundle-SymbolicName") + " (known Maven alias)"
		if bundle == "org.freemarker.freemarker" {
			if parts := freeMarkerOrbitRelease.FindStringSubmatch(manifest.Main.MustGet("Bundle-Version")); len(parts) == 2 &&
				parts[1] == manifest.Main.MustGet("Implementation-Version") {
				add(alias[0], alias[1], parts[1]+"-incubating", source, manifestEvidence("Bundle-Version")+" + "+manifestEvidence("Implementation-Version"))
				return candidates
			}
		}
		for _, version := range versions {
			if bundle == "javax.xml" && version.value == "1.3.4" {
				add(alias[0], alias[1], "1.3.04", source, version.sources[0]+" (Maven release spelling)")
			}
			add(alias[0], alias[1], version.value, source, version.sources[0])
		}
	}
	return candidates
}

func mainCoordinateHeader(manifest *pkg.JavaManifest, keys ...string) (string, string) {
	for _, key := range keys {
		if value := strings.TrimSpace(manifest.Main.MustGet(key)); mavenCoordinate.MatchString(value) {
			return value, key
		}
	}
	return "", ""
}

func manifestCandidateVersions(manifest *pkg.JavaManifest) []archiveVersion {
	var versions []archiveVersion
	for _, key := range []string{"Maven-Version", "Implementation-Version", "Bundle-Version", "Specification-Version"} {
		version := manifest.Main.MustGet(key)
		if release := orbitRelease.FindStringSubmatch(version); len(release) == 2 {
			versions = append(versions, archiveVersion{value: release[1], sources: []string{manifestEvidence(key) + " (release portion)"}})
		}
		if version != "" {
			versions = append(versions, archiveVersion{value: version, sources: []string{manifestEvidence(key)}})
		}
	}
	return versions
}

type verifiedManifestMaven struct {
	candidate manifestMavenCandidate
	match     string
}

func (j *archiveParser) verifyManifestMaven(ctx context.Context, manifest *pkg.JavaManifest) verifiedManifestMaven {
	verifier := j.cfg.archiveVerifier
	if verifier == nil || !strings.EqualFold(j.fileInfo.extension(), "jar") {
		return verifiedManifestMaven{}
	}
	candidates := manifestMavenCandidates(manifest)
	if len(candidates) == 0 {
		return verifiedManifestMaven{}
	}
	local := j.localFingerprint(ctx)
	if local.SHA256 == "" {
		return verifiedManifestMaven{}
	}
	var result verifiedManifestMaven
	for _, candidate := range candidates {
		match := verifier.verifyManifestCandidate(ctx, candidate.id, local, bundleSymbolicName(manifest) != "")
		if match == "" {
			continue
		}
		if result.match != "" {
			// The same payload can be published at different coordinates. Require an unambiguous match.
			return verifiedManifestMaven{}
		}
		result = verifiedManifestMaven{candidate: candidate, match: match}
	}
	return result
}

func (j *archiveParser) localFingerprint(ctx context.Context) archiveFingerprint {
	if j.openArchive == nil {
		return archiveFingerprint{}
	}
	reader, err := j.openArchive()
	if err != nil {
		return archiveFingerprint{}
	}
	defer internal.CloseAndLogError(reader, j.virtualPath())
	fingerprint := fingerprintArchive(ctx, reader)
	for _, d := range j.archiveDigests {
		if d.Algorithm == "sha256" && d.Value == fingerprint.SHA256 {
			return fingerprint
		}
	}
	return archiveFingerprint{}
}

func (v *archiveVerifier) verifyManifestCandidate(ctx context.Context, id maven.ID, local archiveFingerprint, osgi bool) string {
	for _, requestURL := range v.repositoryURLs(id) {
		remote := v.repositoryFingerprint(ctx, requestURL)
		if remote.SHA256 == "" {
			continue
		}
		switch {
		case local.SHA256 == remote.SHA256:
			return archiveMatch
		case local.HasPayload && remote.HasPayload && local.EntriesSHA256 == remote.EntriesSHA256:
			return archiveZIPEntriesEqual
		case osgi && local.HasPayload && remote.HasPayload && local.PayloadSHA256 == remote.PayloadSHA256:
			return overrideOSGiRepack
		}
	}
	return ""
}

func (v *archiveVerifier) repositoryFingerprint(ctx context.Context, url string) archiveFingerprint {
	if cached, ok := v.fingerprints.Load(url); ok {
		return cached.(archiveFingerprint)
	}
	if fingerprint, ok := v.cache.get(url); ok {
		v.fingerprints.Store(url, fingerprint)
		v.results.Store(url, repositoryDigest{value: fingerprint.SHA256})
		return fingerprint
	}
	resp, err := v.get(ctx, url)
	if err != nil {
		return archiveFingerprint{}
	}
	defer internal.CloseAndLogError(resp.Body, "Maven archive response")
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		v.fingerprints.Store(url, archiveFingerprint{})
		v.results.Store(url, repositoryDigest{status: archiveNotFound})
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxVerificationJARBytes {
		return archiveFingerprint{}
	}
	fingerprint := fingerprintArchive(ctx, resp.Body)
	if fingerprint.SHA256 != "" {
		v.fingerprints.Store(url, fingerprint)
		v.results.Store(url, repositoryDigest{value: fingerprint.SHA256})
		v.cache.put(ctx, url, fingerprint)
	}
	return fingerprint
}

type archiveFingerprint struct {
	SHA256        string `json:"sha256"`
	EntriesSHA256 string `json:"entriesSha256"`
	PayloadSHA256 string `json:"payloadSha256"`
	HasPayload    bool   `json:"hasPayload"`
}

func fingerprintArchive(ctx context.Context, r io.Reader) archiveFingerprint {
	data, err := io.ReadAll(io.LimitReader(r, maxVerificationJARBytes+1))
	if err != nil || len(data) > maxVerificationJARBytes || !boundedVerificationDirectory(data) {
		return archiveFingerprint{}
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) > maxVerificationEntries {
		return archiveFingerprint{}
	}
	slices.SortFunc(z.File, func(a, b *zip.File) int { return strings.Compare(a.Name, b.Name) })
	all, payload := sha256.New(), sha256.New()
	var fingerprint archiveFingerprint
	var expanded uint64
	for i, entry := range z.File {
		if ctx.Err() != nil || !safeVerificationEntry(entry.Name) || (i > 0 && z.File[i-1].Name == entry.Name) {
			return archiveFingerprint{}
		}
		if entry.FileInfo().IsDir() {
			if !strings.HasSuffix(entry.Name, "/") || entry.UncompressedSize64 != 0 {
				return archiveFingerprint{}
			}
			continue
		}
		if !entry.Mode().IsRegular() || entry.UncompressedSize64 > maxVerificationExpandedBytes-expanded {
			return archiveFingerprint{}
		}
		expanded += entry.UncompressedSize64
		digest, ok := verificationEntryDigest(entry)
		if !ok {
			return archiveFingerprint{}
		}
		// The separator cannot occur in a valid name, and entry digests have a fixed width.
		_, _ = io.WriteString(all, entry.Name+"\x00")
		_, _ = all.Write(digest)
		if !strings.EqualFold(entry.Name, "META-INF/MANIFEST.MF") && !archiveSigningEntry.MatchString(entry.Name) {
			_, _ = io.WriteString(payload, entry.Name+"\x00")
			_, _ = payload.Write(digest)
			fingerprint.HasPayload = true
		}
	}
	fingerprint.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	fingerprint.EntriesSHA256 = fmt.Sprintf("%x", all.Sum(nil))
	fingerprint.PayloadSHA256 = fmt.Sprintf("%x", payload.Sum(nil))
	return fingerprint
}

// Bound central-directory parsing before archive/zip allocates a File for every header.
// This verification path accepts single-disk, non-ZIP64 JARs within the stricter limits above.
func boundedVerificationDirectory(data []byte) bool {
	const endSize = 22
	for end := len(data) - endSize; end >= 0 && len(data)-end <= endSize+65535; end-- {
		if string(data[end:end+4]) != "PK\x05\x06" {
			continue
		}
		record := data[end:]
		read16 := binary.LittleEndian.Uint16
		if endSize+int(read16(record[20:])) != len(record) {
			continue
		}
		count := int(read16(record[10:]))
		directorySize := int(binary.LittleEndian.Uint32(record[12:]))
		if read16(record[4:]) != 0 || read16(record[6:]) != 0 || read16(record[8:]) != uint16(count) ||
			count > maxVerificationEntries || directorySize < 0 || directorySize > end {
			return false
		}
		directory := data[end-directorySize : end]
		for range count {
			const headerSize = 46
			if len(directory) < headerSize || string(directory[:4]) != "PK\x01\x02" {
				return false
			}
			size := headerSize + int(read16(directory[28:])) + int(read16(directory[30:])) + int(read16(directory[32:]))
			if size > len(directory) {
				return false
			}
			directory = directory[size:]
		}
		return len(directory) == 0
	}
	return false
}

func safeVerificationEntry(name string) bool {
	trimmed := strings.TrimSuffix(name, "/")
	return trimmed != "" && trimmed != "." && trimmed != ".." && !strings.HasPrefix(trimmed, "/") &&
		!strings.HasPrefix(trimmed, "../") && !strings.ContainsAny(trimmed, "\\\x00") && path.Clean(trimmed) == trimmed
}

func verificationEntryDigest(entry *zip.File) ([]byte, bool) {
	r, err := entry.Open()
	if err != nil {
		return nil, false
	}
	defer internal.CloseAndLogError(r, entry.Name)
	h := sha256.New()
	size, err := io.Copy(h, io.LimitReader(r, int64(entry.UncompressedSize64)+1))
	return h.Sum(nil), err == nil && uint64(size) == entry.UncompressedSize64
}
