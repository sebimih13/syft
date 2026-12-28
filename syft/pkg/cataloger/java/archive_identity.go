package java

import (
	"context"
	"path"
	"regexp"
	"strings"

	"github.com/anchore/syft/syft/pkg"
)

const filenameEvidence = "filename"

var manifestGroupPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+$`)

type archiveVersion struct {
	value   string
	sources []string
}

func archiveName(manifest *pkg.JavaManifest, filename archiveFilename) (string, string) {
	if name := bundleSymbolicName(manifest); name != "" {
		return name, manifestEvidence("Bundle-SymbolicName")
	}
	if name := filename.name; name != "" {
		return name, filenameEvidence
	}
	if manifest != nil {
		for _, field := range []string{"Name", "Bundle-Name", "Short-Name", "Extension-Name", "Implementation-Title"} {
			if value := manifest.Main.MustGet(field); value != "" {
				return value, manifestEvidence(field)
			}
		}
	}
	return "", ""
}

func bundleSymbolicName(manifest *pkg.JavaManifest) string {
	if manifest == nil {
		return ""
	}
	return cleanGroupID(manifest.Main.MustGet("Bundle-SymbolicName"))
}

var mavenNameSeparators = strings.NewReplacer("-", "", "_", "", ".", "", " ", "")

// A renamed OSGi bundle can embed its own Maven records under a different artifact name.
// Compare the names only when the POM version is corroborated by the main manifest.
func matchesManifestArtifact(manifest *pkg.JavaManifest, group, artifact, version string) bool {
	if manifest == nil || artifact == "" || version == "" {
		return false
	}
	symbolicName := bundleSymbolicName(manifest)
	if symbolicName == artifact || symbolicName == group+"."+artifact {
		return true
	}
	for _, field := range []string{"Bundle-Version", "Implementation-Version", "Specification-Version"} {
		if version == manifest.Main.MustGet(field) {
			candidate := mavenNameSeparators.Replace(strings.ToLower(artifact))
			if candidate == "" {
				return false
			}
			for _, name := range []string{symbolicName, manifest.Main.MustGet("Bundle-Name"), manifest.Main.MustGet("Implementation-Title")} {
				if strings.HasSuffix(mavenNameSeparators.Replace(strings.ToLower(name)), candidate) {
					return true
				}
			}
			return false
		}
	}
	return false
}

func manifestEvidence(field string) string {
	return "META-INF/MANIFEST.MF#" + field
}

func manifestGroup(manifest *pkg.JavaManifest) (string, string) {
	if manifest != nil {
		for _, field := range []string{"Maven-GroupId", "Group-Id", "Implementation-Vendor-Id", "Specification-Vendor-Id"} {
			if value := strings.TrimSpace(manifest.Main.MustGet(field)); manifestGroupPattern.MatchString(value) ||
				(!strings.HasSuffix(field, "Vendor-Id") && mavenCoordinate.MatchString(value)) {
				return value, manifestEvidence(field)
			}
		}
	}
	return "", ""
}

func (j *archiveParser) fallbackArchiveVersions(ctx context.Context, manifest *pkg.JavaManifest) []archiveVersion {
	var versions []archiveVersion
	add := func(value, source string) {
		if value == "" {
			return
		}
		for i := range versions {
			if versions[i].value == value {
				versions[i].sources = append(versions[i].sources, source)
				return
			}
		}
		versions = append(versions, archiveVersion{value: value, sources: []string{source}})
	}

	// Keep the filename version first, so nested relationships have a stable primary component.
	add(j.fileInfo.version, filenameEvidence)
	if manifest != nil {
		for _, field := range []string{"Bundle-Version", "Implementation-Version", "Specification-Version"} {
			add(manifest.Main.MustGet(field), manifestEvidence(field))
		}
		if len(versions) == 0 {
			add(manifest.Main.MustGet("Plugin-Version"), manifestEvidence("Plugin-Version"))
		}
	}
	if len(versions) == 0 {
		add(j.versionFromPropertiesFile(ctx, manifest), "version.properties")
	}
	if len(versions) == 0 {
		versions = append(versions, archiveVersion{})
	}
	return versions
}

func (j *archiveParser) weakArchiveGroup(manifest *pkg.JavaManifest) (string, string) {
	// The filename can suggest where the prefix of a symbolic name ends. It does not
	// establish that the prefix is a Maven group.
	if j.fileInfo.name != "" {
		if group, ok := strings.CutSuffix(bundleSymbolicName(manifest), "."+j.fileInfo.name); ok && manifestGroupPattern.MatchString(group) {
			return group, manifestEvidence("Bundle-SymbolicName")
		}
	}
	if group := commonClassPackage(j.entries.glob("**/*.class")); group != "" {
		return group, "class packages"
	}
	return "", ""
}

func commonClassPackage(entries []string) string {
	var common []string
	found := false
	for _, entry := range entries {
		if strings.HasPrefix(entry, "META-INF/versions/") {
			_, entry, _ = strings.Cut(strings.TrimPrefix(entry, "META-INF/versions/"), "/")
		}
		if path.Base(entry) == "module-info.class" || strings.HasPrefix(entry, "META-INF/") {
			continue
		}
		entry = strings.TrimPrefix(entry, "BOOT-INF/classes/")
		entry = strings.TrimPrefix(entry, "WEB-INF/classes/")
		parts := strings.Split(path.Dir(entry), "/")
		if !found {
			common, found = parts, true
		} else {
			length := 0
			for length < len(common) && length < len(parts) && common[length] == parts[length] {
				length++
			}
			common = common[:length]
		}
		if len(common) < 2 {
			return ""
		}
	}
	group := strings.Join(common, ".")
	if manifestGroupPattern.MatchString(group) {
		return group
	}
	return ""
}

func (j *archiveParser) declaredBundleClassPath(parent *pkg.Package) string {
	if parent == nil {
		return ""
	}
	metadata, ok := parent.Metadata.(pkg.JavaArchive)
	if !ok || metadata.Manifest == nil {
		return ""
	}
	entry, ok := strings.CutPrefix(j.virtualPath(), metadata.VirtualPath+":")
	if !ok {
		return ""
	}
	for _, clause := range splitUnquoted(metadata.Manifest.Main.MustGet("Bundle-ClassPath"), ',') {
		declared := strings.Trim(strings.TrimSpace(splitUnquoted(clause, ';')[0]), `"`)
		if declared != "" && declared != "." && path.Clean(declared) == entry {
			return declared
		}
	}
	return ""
}
