package java

import (
	"regexp"
	"strings"

	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/pkg/cataloger/java/internal/maven"
)

type ArchiveCatalogerConfig struct {
	// Deprecated: use syft.CreateSBOMConfig.Archive. Only the two Include* booleans are read here, and
	// setting MaxDepth, MaxMemoryBytes or MaxDiskBytes is a configuration error. This will be removed in a
	// future release.
	// capabilities-fields: IncludeIndexedArchives, IncludeUnindexedArchives
	cataloging.ArchiveSearchConfig `yaml:",inline" json:"" mapstructure:",squash"`

	// MavenOffline disables remote Maven requests while allowing configured cache reads.
	// app-config: java.maven-offline
	MavenOffline bool `yaml:"maven-offline" json:"maven-offline" mapstructure:"maven-offline"`

	// 	UseNetwork enables network operations for java package metadata enrichment, such as fetching parent POMs and license information.
	// app-config: java.use-network
	UseNetwork bool `yaml:"use-network" json:"use-network" mapstructure:"use-network"`

	// UseNetworkForArchiveValidation verifies candidate archive coordinates against JAR bytes at MavenBaseURL.
	// app-config: java.use-network-for-archive-validation
	UseNetworkForArchiveValidation bool `yaml:"use-network-for-archive-validation" json:"use-network-for-archive-validation" mapstructure:"use-network-for-archive-validation"`
	// ArchiveValidationCache stores fingerprints between Maven validation scans.
	// app-config: java.archive-validation-cache
	ArchiveValidationCache string `yaml:"archive-validation-cache" json:"archive-validation-cache" mapstructure:"archive-validation-cache"`

	// MavenCentralSearch enables group discovery through the Maven Central indexes.
	// app-config: java.maven-central-search
	MavenCentralSearch bool `yaml:"maven-central-search" json:"maven-central-search" mapstructure:"maven-central-search"`
	// MavenCentralSearchURL selects the primary Maven Central search endpoint base URL.
	// app-config: java.maven-central-search-url
	MavenCentralSearchURL string `yaml:"maven-central-search-url" json:"maven-central-search-url" mapstructure:"maven-central-search-url"`
	// MavenCentralLegacySearchURL selects the legacy Maven Central search endpoint base URL.
	// app-config: java.maven-central-legacy-search-url
	MavenCentralLegacySearchURL string `yaml:"maven-central-legacy-search-url" json:"maven-central-legacy-search-url" mapstructure:"maven-central-legacy-search-url"`
	// MavenCentralSearchCache stores Central search results between scans.
	// app-config: java.maven-central-search-cache
	MavenCentralSearchCache string `yaml:"maven-central-search-cache" json:"maven-central-search-cache" mapstructure:"maven-central-search-cache"`

	centralSearcher      *mavenCentralSearcher
	archiveVerifier      *archiveVerifier
	archivePURLOverrides ArchivePURLOverrides
	mavenCacheExclusions []*regexp.Regexp

	// UseMavenLocalRepository enables searching the local maven repository (`~/.m2/repository` by default) for parent POMs and other metadata.
	// app-config: java.use-maven-local-repository
	UseMavenLocalRepository bool `yaml:"use-maven-localrepository" json:"use-maven-localrepository" mapstructure:"use-maven-localrepository"`

	// MavenLocalRepositoryDir specifies the location of the local maven repository. When not set, defaults to `~/.m2/repository`.
	// app-config: java.maven-local-repository-dir
	MavenLocalRepositoryDir string `yaml:"maven-localrepository-dir" json:"maven-localrepository-dir" mapstructure:"maven-localrepository-dir"`

	// MavenBaseURL specifies the base URL(s) to use for fetching POMs and metadata from maven central or other repositories. When not set, defaults to `https://repo1.maven.org/maven2`.
	// app-config: java.maven-url
	MavenBaseURL string `yaml:"maven-base-url" json:"maven-base-url" mapstructure:"maven-base-url"`

	// MaxParentRecursiveDepth limits how many parent POMs will be fetched recursively before stopping. This prevents fetching excessively deep parent graphs.
	// app-config: java.max-parent-recursive-depth
	MaxParentRecursiveDepth int `yaml:"max-parent-recursive-depth" json:"max-parent-recursive-depth" mapstructure:"max-parent-recursive-depth"`

	// ResolveTransitiveDependencies enables resolving transitive dependencies for java packages found within archives.
	// app-config: java.resolve-transitive-dependencies
	ResolveTransitiveDependencies bool `yaml:"resolve-transitive-dependencies" json:"resolve-transitive-dependencies" mapstructure:"resolve-transitive-dependencies"`
}

func DefaultArchiveCatalogerConfig() ArchiveCatalogerConfig {
	mavenCfg := maven.DefaultConfig()
	search := cataloging.DefaultArchiveSearchConfig()
	return ArchiveCatalogerConfig{
		// only the booleans: depth and limits are not java settings
		ArchiveSearchConfig: cataloging.ArchiveSearchConfig{
			IncludeIndexedArchives:   search.IncludeIndexedArchives,
			IncludeUnindexedArchives: search.IncludeUnindexedArchives,
		},
		MavenCentralSearchURL:         defaultCentralSearchURL,
		MavenCentralLegacySearchURL:   defaultCentralLegacySearchURL,
		UseNetwork:                    mavenCfg.UseNetwork,
		UseMavenLocalRepository:       mavenCfg.UseLocalRepository,
		MavenLocalRepositoryDir:       mavenCfg.LocalRepositoryDir,
		MavenBaseURL:                  strings.Join(mavenCfg.Repositories, ","),
		MaxParentRecursiveDepth:       mavenCfg.MaxParentRecursiveDepth,
		ResolveTransitiveDependencies: false,
	}
}

// WithMavenOffline prevents Maven requests, including POM enrichment, and keeps local cache access.
func (j ArchiveCatalogerConfig) WithMavenOffline(offline bool) ArchiveCatalogerConfig {
	j.MavenOffline = offline
	return j
}

func (j ArchiveCatalogerConfig) WithUseNetwork(input bool) ArchiveCatalogerConfig {
	j.UseNetwork = input
	return j
}

func (j ArchiveCatalogerConfig) WithUseNetworkForArchiveValidation(input bool) ArchiveCatalogerConfig {
	j.UseNetworkForArchiveValidation = input
	return j
}

func (j ArchiveCatalogerConfig) WithArchiveValidationCache(path string) ArchiveCatalogerConfig {
	j.ArchiveValidationCache = path
	return j
}

// WithMavenCacheExclusions skips writes to Java Maven JSON caches for matching artifact IDs.
func (j ArchiveCatalogerConfig) WithMavenCacheExclusions(patterns []*regexp.Regexp) ArchiveCatalogerConfig {
	j.mavenCacheExclusions = patterns
	return j
}

// WithMavenCentralSearch sets opt-in group discovery, index URLs, and the optional JSON cache path.
func (j ArchiveCatalogerConfig) WithMavenCentralSearch(enabled bool, url, legacyURL, cachePath string) ArchiveCatalogerConfig {
	j.MavenCentralSearch = enabled
	j.MavenCentralSearchURL = url
	j.MavenCentralLegacySearchURL = legacyURL
	j.MavenCentralSearchCache = cachePath
	return j
}

// WithArchivePURLOverrides applies trusted Maven coordinates to byte-identical JARs.
func (j ArchiveCatalogerConfig) WithArchivePURLOverrides(input ArchivePURLOverrides) ArchiveCatalogerConfig {
	j.archivePURLOverrides = input
	return j
}

func (j ArchiveCatalogerConfig) WithUseMavenLocalRepository(input bool) ArchiveCatalogerConfig {
	j.UseMavenLocalRepository = input
	return j
}

func (j ArchiveCatalogerConfig) WithMavenLocalRepositoryDir(input string) ArchiveCatalogerConfig {
	j.MavenLocalRepositoryDir = input
	return j
}

func (j ArchiveCatalogerConfig) WithMavenBaseURL(input string) ArchiveCatalogerConfig {
	if input != "" {
		j.MavenBaseURL = input
	}
	return j
}

func (j ArchiveCatalogerConfig) WithResolveTransitiveDependencies(resolveTransitiveDependencies bool) ArchiveCatalogerConfig {
	j.ResolveTransitiveDependencies = resolveTransitiveDependencies
	return j
}

// Deprecated: set archive search with syft.CreateSBOMConfig.Archive and the parent depth with
// WithMaxParentRecursiveDepth. This will be removed in a future release.
func (j ArchiveCatalogerConfig) WithArchiveTraversal(search cataloging.ArchiveSearchConfig, maxDepth int) ArchiveCatalogerConfig {
	j.MaxParentRecursiveDepth = maxDepth
	j.ArchiveSearchConfig = search
	return j
}

func (j ArchiveCatalogerConfig) WithMaxParentRecursiveDepth(depth int) ArchiveCatalogerConfig {
	j.MaxParentRecursiveDepth = depth
	return j
}

func (j ArchiveCatalogerConfig) mavenConfig() maven.Config {
	return maven.Config{
		UseNetwork:              j.UseNetwork && !j.MavenOffline,
		UseLocalRepository:      j.UseMavenLocalRepository,
		LocalRepositoryDir:      j.MavenLocalRepositoryDir,
		Repositories:            strings.Split(j.MavenBaseURL, ","),
		MaxParentRecursiveDepth: j.MaxParentRecursiveDepth,
	}
}
