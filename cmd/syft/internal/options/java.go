package options

import (
	"fmt"
	"os"
	"regexp"

	"github.com/anchore/clio"
	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/syft/pkg/cataloger/java"
)

type javaConfig struct {
	ArchivePURLOverridesPath string `yaml:"archive-purl-overrides" json:"archive-purl-overrides" mapstructure:"archive-purl-overrides"`
	archivePURLOverrides     java.ArchivePURLOverrides

	MavenOffline                   bool     `yaml:"maven-offline" json:"maven-offline" mapstructure:"maven-offline"`
	MavenCentralSearch             bool     `yaml:"maven-central-search" json:"maven-central-search" mapstructure:"maven-central-search"`
	MavenCentralSearchURL          string   `yaml:"maven-central-search-url" json:"maven-central-search-url" mapstructure:"maven-central-search-url"`
	MavenCentralLegacySearchURL    string   `yaml:"maven-central-legacy-search-url" json:"maven-central-legacy-search-url" mapstructure:"maven-central-legacy-search-url"`
	MavenCentralSearchCache        string   `yaml:"maven-central-search-cache" json:"maven-central-search-cache" mapstructure:"maven-central-search-cache"`
	MavenCacheExclusions           []string `yaml:"maven-cache-exclusions" json:"maven-cache-exclusions" mapstructure:"maven-cache-exclusions"`
	mavenCacheExclusions           []*regexp.Regexp
	UseNetwork                     *bool  `yaml:"use-network" json:"use-network" mapstructure:"use-network"`
	UseNetworkForArchiveValidation bool   `yaml:"use-network-for-archive-validation" json:"use-network-for-archive-validation" mapstructure:"use-network-for-archive-validation"`
	ArchiveValidationCache         string `yaml:"archive-validation-cache" json:"archive-validation-cache" mapstructure:"archive-validation-cache"`
	UseMavenLocalRepository        *bool  `yaml:"use-maven-local-repository" json:"use-maven-local-repository" mapstructure:"use-maven-local-repository"`
	MavenLocalRepositoryDir        string `yaml:"maven-local-repository-dir" json:"maven-local-repository-dir" mapstructure:"maven-local-repository-dir"`
	MavenURL                       string `yaml:"maven-url" json:"maven-url" mapstructure:"maven-url"`
	MaxParentRecursiveDepth        int    `yaml:"max-parent-recursive-depth" json:"max-parent-recursive-depth" mapstructure:"max-parent-recursive-depth"`
	ResolveTransitiveDependencies  bool   `yaml:"resolve-transitive-dependencies" json:"resolve-transitive-dependencies" mapstructure:"resolve-transitive-dependencies"`
}

func defaultJavaConfig() javaConfig {
	def := java.DefaultArchiveCatalogerConfig()

	return javaConfig{
		MavenCentralSearchURL:         def.MavenCentralSearchURL,
		MavenCentralLegacySearchURL:   def.MavenCentralLegacySearchURL,
		UseNetwork:                    nil, // this defaults to false, which is the API default
		MaxParentRecursiveDepth:       def.MaxParentRecursiveDepth,
		UseMavenLocalRepository:       nil, // this defaults to false, which is the API default
		MavenLocalRepositoryDir:       def.MavenLocalRepositoryDir,
		MavenURL:                      def.MavenBaseURL,
		ResolveTransitiveDependencies: def.ResolveTransitiveDependencies,
	}
}

var _ interface {
	clio.FieldDescriber
} = (*javaConfig)(nil)

func (o *javaConfig) DescribeFields(descriptions clio.FieldDescriptionSet) {
	descriptions.Add(&o.ArchivePURLOverridesPath, `local JSON file mapping JAR SHA-256 digests to canonical Maven PURLs, with optional OSGi repack provenance`)
	descriptions.Add(&o.MavenOffline, `disable Java Maven network requests, including POM enrichment. Enabled archive validation and Central search can read their caches`)
	descriptions.Add(&o.MavenCentralSearch, `discover missing Maven groups through Central and verify candidate JARs at 'maven-url'`)
	descriptions.Add(&o.MavenCentralSearchURL, `primary Maven Central Solr search base URL`)
	descriptions.Add(&o.MavenCentralLegacySearchURL, `legacy Maven Central Solr search base URL`)
	descriptions.Add(&o.MavenCentralSearchCache, `read and update a JSON cache of Maven Central artifact/version group candidates`)
	descriptions.Add(&o.MavenCacheExclusions, `artifact ID regexes to exclude from writes to both Java Maven JSON caches`)
	descriptions.Add(&o.UseNetwork, `enables Syft to use the network to fetch version and license information for packages when
a parent or imported pom file is not found in the local maven repository.
the pom files are downloaded from the remote Maven repository at 'maven-url'`)
	descriptions.Add(&o.UseNetworkForArchiveValidation, `resolve or verify Java archive coordinates at 'maven-url' by comparing JAR bytes or OSGi repack contents`)
	descriptions.Add(&o.ArchiveValidationCache, `read and update a JSON cache of Maven archive fingerprints when archive validation is enabled`)
	descriptions.Add(&o.MavenURL, `maven repository to use, defaults to Maven central`)
	descriptions.Add(&o.MaxParentRecursiveDepth, `depth to recursively resolve parent POMs, no limit if <= 0`)
	descriptions.Add(&o.UseMavenLocalRepository, `use the local Maven repository to retrieve pom files. When Maven is installed and was previously used
for building the software that is being scanned, then most pom files will be available in this
repository on the local file system. this greatly speeds up scans. when all pom files are available
in the local repository, then 'use-network' is not needed.
TIP: If you want to download all required pom files to the local repository without running a full
build, run 'mvn help:effective-pom' before performing the scan with syft.`)
	descriptions.Add(&o.MavenLocalRepositoryDir, `override the default location of the local Maven repository. 
the default is the subdirectory '.m2/repository' in your home directory`)
	descriptions.Add(&o.ResolveTransitiveDependencies, `resolve transient dependencies such as those defined in a dependency's POM on Maven central`)
}

func (o *javaConfig) loadMavenCacheExclusions() error {
	o.mavenCacheExclusions = nil
	for _, expression := range o.MavenCacheExclusions {
		pattern, err := regexp.Compile(expression)
		if err != nil {
			return fmt.Errorf("invalid --exclude-cache pattern %q: %w", expression, err)
		}
		o.mavenCacheExclusions = append(o.mavenCacheExclusions, pattern)
	}
	return nil
}

func (o *javaConfig) loadArchivePURLOverrides() error {
	o.archivePURLOverrides = java.ArchivePURLOverrides{}
	if o.ArchivePURLOverridesPath == "" {
		return nil
	}
	f, err := os.Open(o.ArchivePURLOverridesPath)
	if err != nil {
		return fmt.Errorf("open Java archive PURL overrides: %w", err)
	}
	defer internal.CloseAndLogError(f, o.ArchivePURLOverridesPath)
	o.archivePURLOverrides, err = java.ParseArchivePURLOverrides(f)
	if err != nil {
		return fmt.Errorf("read Java archive PURL overrides %q: %w", o.ArchivePURLOverridesPath, err)
	}
	return nil
}
