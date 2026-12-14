// Command syncspec refreshes what the SDK vendors from outside: the bundled openapi.json
// that the contract test reads, and the ProofAge SDK standard (its manifest, fixtures,
// schemas and shared paragraphs) under testdata/sdk-standard.
//
//	go run ./internal/cmd/syncspec
//	go run ./internal/cmd/syncspec -check
//
// The spec comes from https://docs.proofage.net/openapi.json. Set PROOFAGE_OPENAPI_SRC to a
// URL or a file path (such as ../proofage-docs/openapi.json before the docs are published)
// to read from there instead. The standard comes from the tagged raw files of
// https://github.com/ProofAge/sdk-standard. Set PROOFAGE_STANDARD_SRC to a directory (a
// checkout of the standard) or a URL base to read from there instead. Run it from the module
// root; the spec goes to openapi.json, or to the path given with -o.
//
// With -check nothing is written: every difference between what is bundled and the live
// sources is printed, and the exit status is 1 if there is any. The live standard is the
// highest v<N> tag of the standard's repository, never its main branch; while no such tag
// exists the standard is not compared (the spec still is), and a message says so.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultSource = "https://docs.proofage.net/openapi.json"

	standardVersion = "1"
	standardTag     = "v" + standardVersion
	standardRaw     = "https://raw.githubusercontent.com/ProofAge/sdk-standard"
	standardRepo    = "https://github.com/ProofAge/sdk-standard.git"
	standardDir     = "testdata/sdk-standard"
)

// vendoredDirs are the directories of the standard that are copied; manifest.json sits
// beside them.
var vendoredDirs = []string{"fixtures", "schemas", "shared"}

// manifestPath matches the only paths a manifest may list.
var manifestPath = regexp.MustCompile(`^(fixtures|schemas|shared)/[A-Za-z0-9._-]+$`)

func main() {
	out := flag.String("o", "openapi.json", "where to write the spec")
	checkOnly := flag.Bool("check", false, "write nothing; print every difference from the live spec and standard")
	flag.Parse()
	specSrc := os.Getenv("PROOFAGE_OPENAPI_SRC")
	if specSrc == "" {
		specSrc = defaultSource
	}
	stdSrc := os.Getenv("PROOFAGE_STANDARD_SRC")

	if *checkOnly {
		latest := ""
		if stdSrc == "" {
			listing, err := lsRemoteTags()
			if err != nil {
				fail(err)
			}
			latest = latestStandardTag(listing)
			if latest == "" {
				fmt.Fprintln(os.Stderr, "syncspec: no released standard tag yet (no v<N> tag in "+standardRepo+"); the standard is not compared, only the spec")
			} else {
				stdSrc = standardRaw + "/" + latest
			}
		}
		diffs, err := check(specSrc, *out, stdSrc, standardDir, latest)
		if err != nil {
			fail(err)
		}
		for _, d := range diffs {
			fmt.Println(d)
		}
		if len(diffs) > 0 {
			os.Exit(1)
		}
		fmt.Println("syncspec: the bundled spec and standard are current")
		return
	}

	if stdSrc == "" {
		stdSrc = standardRaw + "/" + standardTag
	}
	if err := run(specSrc, *out); err != nil {
		fail(err)
	}
	fmt.Println("syncspec: wrote", *out, "from", specSrc)
	written, err := syncStandard(stdSrc, standardDir)
	if err != nil {
		fail(err)
	}
	fmt.Printf("syncspec: wrote %d files to %s from %s\n", len(written), standardDir, stdSrc)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "syncspec:", err)
	os.Exit(1)
}

// specBytes reads and checks the spec at src, and returns the bytes run writes.
func specBytes(src string) ([]byte, error) {
	data, err := fetch(src)
	if err != nil {
		return nil, err
	}
	var doc struct {
		OpenAPI string         `json:"openapi"`
		Paths   map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s is not JSON: %w", src, err)
	}
	if doc.OpenAPI == "" || len(doc.Paths) == 0 {
		return nil, fmt.Errorf("%s is not an OpenAPI document with paths", src)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		data = append(data, '\n')
	}
	return data, nil
}

func run(src, dest string) error {
	data, err := specBytes(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dest, data, 0o644)
}

type standardManifest struct {
	Standard string `json:"standard"`
	Files    map[string]struct {
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

// readManifest parses and checks a manifest: the version it declares and the paths it lists.
func readManifest(data []byte) (*standardManifest, error) {
	var m standardManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("manifest.json is not JSON: %w", err)
	}
	if m.Standard != standardVersion {
		return nil, fmt.Errorf("manifest.json declares standard %q; this SDK vendors standard %q", m.Standard, standardVersion)
	}
	for rel, f := range m.Files {
		name := rel[strings.LastIndex(rel, "/")+1:]
		if !manifestPath.MatchString(rel) || name == "." || name == ".." {
			return nil, fmt.Errorf("manifest.json lists %q, which is not a file directly under fixtures/, schemas/ or shared/", rel)
		}
		if len(f.SHA256) != 64 {
			return nil, fmt.Errorf("manifest.json: %s has no sha256", rel)
		}
	}
	return &m, nil
}

// syncStandard copies the standard's manifest and every file it lists from src (a
// directory or a URL base) to dest, byte for byte, after checking each file against its
// hash. Nothing is written unless everything checks. Files under the vendored directories
// that the manifest no longer lists are removed. It returns the paths written, relative to dest.
func syncStandard(src, dest string) ([]string, error) {
	raw, err := fetchFrom(src, "manifest.json")
	if err != nil {
		return nil, err
	}
	m, err := readManifest(raw)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(m.Files))
	for rel := range m.Files {
		names = append(names, rel)
	}
	sort.Strings(names)
	contents := make(map[string][]byte, len(names))
	for _, rel := range names {
		data, err := fetchFrom(src, rel)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != m.Files[rel].SHA256 {
			return nil, fmt.Errorf("%s does not match the sha256 of manifest.json", rel)
		}
		contents[rel] = data
	}

	written := []string{"manifest.json"}
	if err := writeFile(filepath.Join(dest, "manifest.json"), raw); err != nil {
		return nil, err
	}
	for _, rel := range names {
		if err := writeFile(filepath.Join(dest, filepath.FromSlash(rel)), contents[rel]); err != nil {
			return nil, err
		}
		written = append(written, rel)
	}
	for _, dir := range vendoredDirs {
		entries, err := os.ReadDir(filepath.Join(dest, dir))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			rel := dir + "/" + e.Name()
			if _, listed := m.Files[rel]; !listed {
				if err := os.RemoveAll(filepath.Join(dest, dir, e.Name())); err != nil {
					return nil, err
				}
			}
		}
	}
	return written, nil
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// check returns what differs between what is bundled and the sources. The spec differs when
// the bundled bytes are not what run would write from specSrc. The standard, when standardSrc
// is not empty, differs when latestTag is not empty and is not standardTag, or when the
// vendored manifest.json bytes are not those at standardSrc.
func check(specSrc, specPath, standardSrc, standardDest, latestTag string) ([]string, error) {
	var diffs []string
	want, err := specBytes(specSrc)
	if err != nil {
		return nil, err
	}
	have, err := os.ReadFile(specPath)
	if err != nil || !bytes.Equal(have, want) {
		diffs = append(diffs, specPath+" differs from "+specSrc+"; run go run ./internal/cmd/syncspec")
	}
	if latestTag != "" && latestTag != standardTag {
		diffs = append(diffs, "the standard has a newer release, "+latestTag+", than the vendored "+standardTag)
	}
	if standardSrc != "" {
		live, err := fetchFrom(standardSrc, "manifest.json")
		if err != nil {
			return nil, err
		}
		vendored, err := os.ReadFile(filepath.Join(standardDest, "manifest.json"))
		if err != nil || !bytes.Equal(vendored, live) {
			diffs = append(diffs, filepath.ToSlash(filepath.Join(standardDest, "manifest.json"))+" differs from "+standardSrc+"/manifest.json; run go run ./internal/cmd/syncspec")
		}
	}
	return diffs, nil
}

var releaseTag = regexp.MustCompile(`refs/tags/(v([0-9]+))$`)

// latestStandardTag returns the highest v<N> among the refs/tags/v<N> lines of
// `git ls-remote --tags` output, compared as numbers (v10 is above v9). Other tags are
// ignored. It is "" when there is none.
func latestStandardTag(lsRemote string) string {
	best, bestN := "", -1
	for _, line := range strings.Split(lsRemote, "\n") {
		m := releaseTag.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[2])
		if err == nil && n > bestN {
			best, bestN = m[1], n
		}
	}
	return best
}

func lsRemoteTags() (string, error) {
	cmd := exec.Command("git", "ls-remote", "--tags", "--refs", standardRepo, "v*")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git ls-remote %s: %w: %s", standardRepo, err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// fetchFrom reads rel under base, a directory or a URL base.
func fetchFrom(base, rel string) ([]byte, error) {
	if strings.HasPrefix(base, "http://") || strings.HasPrefix(base, "https://") {
		return fetch(strings.TrimRight(base, "/") + "/" + rel)
	}
	return os.ReadFile(filepath.Join(base, filepath.FromSlash(rel)))
}

func fetch(src string) ([]byte, error) {
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Get(src)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: HTTP %d", src, resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	}
	return os.ReadFile(src)
}
