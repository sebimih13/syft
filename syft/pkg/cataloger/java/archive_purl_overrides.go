package java

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/anchore/packageurl-go"

	"github.com/anchore/syft/syft/pkg"
)

const (
	archiveOverrideSource = "SHA-256 PURL override"
	overrideExact         = "exact"
	overrideOSGiRepack    = "osgi-repack"
)

type archivePURLOverride struct {
	purl      packageurl.PackageURL
	matchType string
}

// ArchivePURLOverrides describes trusted Maven coordinates keyed by the SHA-256 of exact JAR bytes.
type ArchivePURLOverrides struct {
	byDigest map[string]archivePURLOverride
}

// ParseArchivePURLOverrides parses a JSON map of local SHA-256 digests to Maven PURLs and optional match types.
func ParseArchivePURLOverrides(r io.Reader) (ArchivePURLOverrides, error) {
	dec := json.NewDecoder(r)
	start, err := dec.Token()
	if err != nil {
		return ArchivePURLOverrides{}, err
	}
	if start != json.Delim('{') {
		return ArchivePURLOverrides{}, fmt.Errorf("expected a JSON object mapping SHA-256 digests to Maven PURLs")
	}
	overrides := ArchivePURLOverrides{byDigest: make(map[string]archivePURLOverride)}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return ArchivePURLOverrides{}, err
		}
		digest := strings.ToLower(key.(string))
		if b, err := hex.DecodeString(digest); err != nil || len(b) != sha256.Size {
			return ArchivePURLOverrides{}, fmt.Errorf("invalid SHA-256 digest %q", key)
		}
		if _, exists := overrides.byDigest[digest]; exists {
			return ArchivePURLOverrides{}, fmt.Errorf("duplicate SHA-256 digest %q", key)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return ArchivePURLOverrides{}, fmt.Errorf("invalid PURL for SHA-256 %s: %w", digest, err)
		}
		override, err := parseArchivePURLOverride(value)
		if err != nil {
			return ArchivePURLOverrides{}, fmt.Errorf("invalid override for SHA-256 %s: %w", digest, err)
		}
		overrides.byDigest[digest] = override
	}
	if _, err := dec.Token(); err != nil {
		return ArchivePURLOverrides{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ArchivePURLOverrides{}, fmt.Errorf("unexpected content after the SHA-256 override map")
	}
	return overrides, nil
}

func parseArchivePURLOverride(value json.RawMessage) (archivePURLOverride, error) {
	var input struct {
		PURL      string `json:"purl"`
		MatchType string `json:"matchType"`
	}
	if value[0] == '"' {
		if err := json.Unmarshal(value, &input.PURL); err != nil {
			return archivePURLOverride{}, err
		}
		input.MatchType = overrideExact
	} else {
		dec := json.NewDecoder(bytes.NewReader(value))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&input); err != nil {
			return archivePURLOverride{}, err
		}
	}
	if input.MatchType != overrideExact && input.MatchType != overrideOSGiRepack {
		return archivePURLOverride{}, fmt.Errorf("expected matchType %q or %q, got %q", overrideExact, overrideOSGiRepack, input.MatchType)
	}
	p, err := packageurl.FromString(input.PURL)
	if err != nil || p.Type != packageurl.TypeMaven || !mavenCoordinate.MatchString(p.Namespace) ||
		!mavenCoordinate.MatchString(p.Name) || !mavenCoordinate.MatchString(p.Version) ||
		strings.HasSuffix(p.Namespace, ".") || strings.Contains(p.Namespace, "..") ||
		len(p.Qualifiers) > 0 || p.Subpath != "" || p.ToString() != input.PURL {
		return archivePURLOverride{}, fmt.Errorf("expected a canonical Maven group/artifact/version PURL, got %q", input.PURL)
	}
	return archivePURLOverride{purl: p, matchType: input.MatchType}, nil
}

func (j *archiveParser) purlOverride() (string, archivePURLOverride) {
	overrides := j.cfg.archivePURLOverrides.byDigest
	if len(overrides) == 0 || !strings.EqualFold(j.fileInfo.extension(), "jar") {
		return "", archivePURLOverride{}
	}
	for _, d := range j.archiveDigests {
		if d.Algorithm == "sha256" {
			if p, ok := overrides[d.Value]; ok {
				return d.Value, p
			}
			break
		}
	}
	return "", archivePURLOverride{}
}

func archiveOverrideIdentity(override archivePURLOverride, digest, classPath string, manifest *pkg.JavaManifest, observed []archiveVersion) *pkg.JavaArchiveIdentity {
	identity := &pkg.JavaArchiveIdentity{
		GroupID: override.purl.Namespace, GroupSource: archiveOverrideSource, ArtifactSource: archiveOverrideSource,
		OverrideSHA256: digest, OverrideMatchType: override.matchType, BundleClassPath: classPath,
	}
	recordArchiveVersionEvidence(identity, manifest, observed, override.matchType == overrideOSGiRepack)
	return identity
}

func recordArchiveVersionEvidence(identity *pkg.JavaArchiveIdentity, manifest *pkg.JavaManifest, observed []archiveVersion, retainBundle bool) {
	if retainBundle && manifest != nil {
		identity.OriginalBundleSymbolicName = bundleSymbolicName(manifest)
		identity.OriginalBundleVersion = manifest.Main.MustGet("Bundle-Version")
	}
	for _, v := range observed {
		if v.value != "" {
			identity.ObservedVersions = append(identity.ObservedVersions, pkg.JavaArchiveVersionObservation{Version: v.value, Sources: v.sources})
		}
	}
}
