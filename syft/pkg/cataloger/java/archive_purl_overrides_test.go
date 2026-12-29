package java

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/pkg"
)

func TestParseArchivePURLOverrides(t *testing.T) {
	digest := strings.Repeat("ba", 32)
	const canonical = "pkg:maven/org.example/replacement@3.0"
	for _, input := range []string{
		`null`, `[]`, `{"bad-digest":"` + canonical + `"}`,
		fmt.Sprintf(`{%q:"pkg:generic/artifact@1"}`, digest),
		fmt.Sprintf(`{%q:"pkg:maven/org.example/artifact"}`, digest),
		fmt.Sprintf(`{%q:"pkg:maven/org/example/artifact@1"}`, digest),
		fmt.Sprintf(`{%q:"pkg:maven/org.example/artifact@1?classifier=sources"}`, digest),
		fmt.Sprintf(`{%q:%q,%q:%q}`, digest, canonical, strings.ToUpper(digest), canonical),
		fmt.Sprintf(`{%q:{"purl":%q,"matchType":"unknown"}}`, digest, canonical),
		fmt.Sprintf(`{%q:{"purl":%q}}`, digest, canonical),
		fmt.Sprintf(`{%q:{"purl":%q,"matchType":"osgi-repack","wrongField":"unexpected"}}`, digest, canonical),
		fmt.Sprintf(`{%q:%q} true`, digest, canonical),
	} {
		_, err := ParseArchivePURLOverrides(strings.NewReader(input))
		assert.Error(t, err, "%s", input)
	}
	overrides, err := ParseArchivePURLOverrides(strings.NewReader(fmt.Sprintf(`{%q:%q}`, strings.ToUpper(digest), canonical)))
	require.NoError(t, err)
	p := overrides.byDigest[digest]
	assert.Equal(t, canonical, p.purl.ToString())
	assert.Equal(t, overrideExact, p.matchType)
	overrides, err = ParseArchivePURLOverrides(strings.NewReader(fmt.Sprintf(`{%q:{"purl":%q,"matchType":"osgi-repack"}}`, digest, canonical)))
	require.NoError(t, err)
	p = overrides.byDigest[digest]
	assert.Equal(t, canonical, p.purl.ToString())
	assert.Equal(t, overrideOSGiRepack, p.matchType)
}

func TestArchivePURLOverrideReplacesMainIdentityAndKeepsEvidence(t *testing.T) {
	data := archiveFixture(t, map[string]string{
		"META-INF/MANIFEST.MF":                           poiManifest,
		"META-INF/maven/com.old/poi/pom.properties":      "groupId=com.old\nartifactId=poi\nversion=2.1\n",
		"META-INF/maven/com.other/shaded/pom.properties": "groupId=com.other\nartifactId=shaded\nversion=9.0\n",
	})
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	const canonical = "pkg:maven/org.example/replacement@3.0"
	overrides, err := ParseArchivePURLOverrides(strings.NewReader(fmt.Sprintf(`{%q:%q}`, digest, canonical)))
	require.NoError(t, err)
	cfg := DefaultArchiveCatalogerConfig().WithArchivePURLOverrides(overrides)
	packages, relationships := parseArchiveFixture(t, cfg, "poi-3.13-20150929.jar", data)
	require.Len(t, packages, 2)
	p := packages[0]
	assert.Equal(t, canonical, p.PURL)
	assert.Equal(t, "replacement", p.Name)
	assert.Equal(t, "3.0", p.Version)
	metadata := p.Metadata.(pkg.JavaArchive)
	assert.Equal(t, "2.1", metadata.PomProperties.Version)
	identity := metadata.Identity
	assert.Equal(t, "org.example", identity.GroupID)
	assert.Equal(t, digest, identity.OverrideSHA256)
	assert.Equal(t, overrideExact, identity.OverrideMatchType)
	assert.Equal(t, archiveOverrideSource, identity.GroupSource)
	assert.Equal(t, archiveOverrideSource, identity.ArtifactSource)
	assert.Equal(t, []string{archiveOverrideSource}, identity.VersionSources)
	assert.Equal(t, []pkg.JavaArchiveVersionObservation{
		{Version: "3.13-20150929", Sources: []string{"filename"}},
		{Version: "3.13", Sources: []string{"META-INF/MANIFEST.MF#Implementation-Version", "META-INF/MANIFEST.MF#Specification-Version"}},
	}, identity.ObservedVersions)
	assert.Equal(t, "pkg:maven/com.other/shaded@9.0", packages[1].PURL)
	require.Len(t, relationships, 1)
	assert.Equal(t, p.ID(), relationships[0].To.ID())

	// The same filename with different bytes continues through normal coordinate discovery.
	other := archiveFixture(t, map[string]string{"META-INF/MANIFEST.MF": poiManifest})
	packages, _ = parseArchiveFixture(t, cfg, "poi-3.13-20150929.jar", other)
	require.Len(t, packages, 2)
	assert.Equal(t, "pkg:maven/org.apache.poi/poi@3.13-20150929", packages[0].PURL)
	assert.Equal(t, "pkg:maven/org.apache.poi/poi@3.13", packages[1].PURL)
}
