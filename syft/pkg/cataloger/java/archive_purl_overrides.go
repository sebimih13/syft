package java

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/anchore/packageurl-go"

	"github.com/anchore/syft/syft/pkg"
)

const archiveOverrideSource = "SHA-256 PURL override"

// ArchivePURLOverrides describes trusted Maven coordinates keyed by the SHA-256 of exact JAR bytes.
type ArchivePURLOverrides struct {
	byDigest map[string]packageurl.PackageURL
}

// ParseArchivePURLOverrides parses a JSON object mapping SHA-256 digests to canonical Maven PURLs.
func ParseArchivePURLOverrides(r io.Reader) (ArchivePURLOverrides, error) {
	dec := json.NewDecoder(r)
	start, err := dec.Token()
	if err != nil {
		return ArchivePURLOverrides{}, err
	}
	if start != json.Delim('{') {
		return ArchivePURLOverrides{}, fmt.Errorf("expected a JSON object mapping SHA-256 digests to Maven PURLs")
	}
	overrides := ArchivePURLOverrides{byDigest: make(map[string]packageurl.PackageURL)}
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
		var value string
		if err := dec.Decode(&value); err != nil {
			return ArchivePURLOverrides{}, fmt.Errorf("invalid PURL for SHA-256 %s: %w", digest, err)
		}
		p, err := packageurl.FromString(value)
		if err != nil || p.Type != packageurl.TypeMaven || !mavenCoordinate.MatchString(p.Namespace) ||
			!mavenCoordinate.MatchString(p.Name) || !mavenCoordinate.MatchString(p.Version) ||
			strings.HasSuffix(p.Namespace, ".") || strings.Contains(p.Namespace, "..") ||
			len(p.Qualifiers) > 0 || p.Subpath != "" || p.ToString() != value {
			return ArchivePURLOverrides{}, fmt.Errorf("expected a canonical Maven group/artifact/version PURL for SHA-256 %s, got %q", digest, value)
		}
		overrides.byDigest[digest] = p
	}
	if _, err := dec.Token(); err != nil {
		return ArchivePURLOverrides{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ArchivePURLOverrides{}, fmt.Errorf("unexpected content after the SHA-256 override map")
	}
	return overrides, nil
}

func (j *archiveParser) purlOverride() (string, packageurl.PackageURL) {
	overrides := j.cfg.archivePURLOverrides.byDigest
	if len(overrides) == 0 || !strings.EqualFold(j.fileInfo.extension(), "jar") {
		return "", packageurl.PackageURL{}
	}
	for _, d := range j.archiveDigests {
		if d.Algorithm == "sha256" {
			if p, ok := overrides[d.Value]; ok {
				return d.Value, p
			}
			break
		}
	}
	return "", packageurl.PackageURL{}
}

func archiveOverrideIdentity(group, digest, classPath string, observed []archiveVersion) *pkg.JavaArchiveIdentity {
	identity := &pkg.JavaArchiveIdentity{
		GroupID: group, GroupSource: archiveOverrideSource, ArtifactSource: archiveOverrideSource,
		OverrideSHA256: digest, BundleClassPath: classPath,
	}
	for _, v := range observed {
		if v.value != "" {
			identity.ObservedVersions = append(identity.ObservedVersions, pkg.JavaArchiveVersionObservation{Version: v.value, Sources: v.sources})
		}
	}
	return identity
}
