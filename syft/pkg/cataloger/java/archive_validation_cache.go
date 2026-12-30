package java

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/anchore/syft/internal/log"
)

// The outer key is the artifactId. The URL distinguishes versions, groups and repositories.
type archiveValidationEntries map[string]map[string]archiveFingerprint

type archiveValidationCache struct {
	file       string
	mu         sync.Mutex
	entries    archiveValidationEntries
	exclusions []*regexp.Regexp
}

func newArchiveValidationCache(file string, exclusions []*regexp.Regexp) *archiveValidationCache {
	if file == "" {
		return nil
	}
	entries, err := readArchiveValidationCache(file)
	if err != nil {
		log.Warnf("unable to read Maven archive validation cache %q: %v", file, err)
		return nil
	}
	return &archiveValidationCache{file: file, entries: entries, exclusions: exclusions}
}

func readArchiveValidationCache(file string) (archiveValidationEntries, error) {
	return readMavenJSONCache[archiveFingerprint](file)
}

func readMavenJSONCache[T any](file string) (map[string]map[string]T, error) {
	data, err := os.ReadFile(file)
	entries := make(map[string]map[string]T)
	if errors.Is(err, os.ErrNotExist) {
		return entries, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	if entries == nil {
		return nil, fmt.Errorf("expected a JSON object")
	}
	return entries, nil
}

func cacheArtifactID(repositoryURL string) string {
	u, err := url.Parse(repositoryURL)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return path.Base(path.Dir(path.Dir(u.Path)))
}

func (c *archiveValidationCache) get(repositoryURL string) (archiveFingerprint, bool) {
	if c == nil {
		return archiveFingerprint{}, false
	}
	artifact := cacheArtifactID(repositoryURL)
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.entries[artifact][repositoryURL]
	wholeFileOnly := !entry.HasPayload && entry.EntriesSHA256 == "" && entry.PayloadSHA256 == ""
	validZIP := validCacheDigest(entry.EntriesSHA256) && validCacheDigest(entry.PayloadSHA256) &&
		(entry.RhinoEngineEntriesV2SHA256 == "" || validCacheDigest(entry.RhinoEngineEntriesV2SHA256))
	valid := artifact != "" && validCacheDigest(entry.SHA256) && (wholeFileOnly || validZIP)
	return entry, valid
}

func validCacheDigest(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func (c *archiveValidationCache) put(ctx context.Context, repositoryURL string, entry archiveFingerprint) {
	if c == nil {
		return
	}
	artifact := cacheArtifactID(repositoryURL)
	if artifact == "" || excludedFromMavenCache(artifact, c.exclusions) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.write(ctx, artifact, repositoryURL, entry); err != nil {
		log.Warnf("unable to update Maven archive validation cache %q: %v", c.file, err)
	}
}

func excludedFromMavenCache(artifact string, patterns []*regexp.Regexp) bool {
	return slices.ContainsFunc(patterns, func(pattern *regexp.Regexp) bool {
		return pattern.MatchString(artifact)
	})
}

func (c *archiveValidationCache) write(ctx context.Context, artifact, repositoryURL string, entry archiveFingerprint) error {
	entries, err := updateMavenJSONCache(ctx, c.file, artifact, repositoryURL, entry)
	if err == nil {
		c.entries = entries
	}
	return err
}

func updateMavenJSONCache[T any](ctx context.Context, file, artifact, key string, entry T) (map[string]map[string]T, error) {
	// shortcut: a hard-killed writer can leave a lock directory; remove it only when no scan is using the cache.
	lock := file + ".lock"
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		err := os.Mkdir(lock, 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("cache lock %q: %w", lock, ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	defer os.Remove(lock)

	// Merge additions from other scans before atomically replacing the JSON.
	entries, err := readMavenJSONCache[T](file)
	if err != nil {
		return nil, err
	}
	if entries[artifact] == nil {
		entries[artifact] = make(map[string]T)
	}
	entries[artifact][key] = entry
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return nil, err
	}
	temp, err := os.CreateTemp(filepath.Dir(file), ".maven-cache-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(append(data, '\n'))
	if err := errors.Join(writeErr, temp.Close()); err != nil {
		return nil, err
	}
	if err := os.Rename(temp.Name(), file); err != nil {
		return nil, err
	}
	return entries, nil
}
