package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Rolling updates (docs/DESIGN.md "Rolling updates and the asset origin"):
// every /assets/ file is content-hashed and immutable. index.html loads them
// with Subresource Integrity (always) and, with http.assets_url, from an
// asset origin that keeps every version's files, so a page from one version
// still loads while instances of another serve it. The build ID identifies
// the embedded UI bundle; API responses carry it (X-Hush-Build) so an open
// tab can tell that a different UI is being served.

// buildIDLen: hex characters of the manifest hash used as the build ID.
const buildIDLen = 12

// buildHeader carries the build ID on every API response.
const buildHeader = "X-Hush-Build"

// integrityPolicy makes supporting browsers (Chromium 138+, Firefox 145+)
// refuse any script that has no integrity metadata, so even a future
// <script> or lazy chunk without SRI fails closed instead of running
// unverified code from the asset origin. Only scripts: the operator's
// custom CSS (/branding/) changes at runtime and cannot carry a hash.
const integrityPolicy = "blocked-destinations=(script)"

// assetFiles maps each embedded asset path (assets/x.js) to its SRI value.
func assetFiles(assets map[string]*staticAsset) map[string]string {
	out := make(map[string]string, len(assets))
	for p, a := range assets {
		out[p] = a.sri
	}
	return out
}

// buildID hashes the sorted list of asset paths and their SRI values: it
// changes exactly when the UI bundle does (dev builds included, which all
// report version "dev") and reveals nothing that index.html's hashed file
// names don't already.
func buildID(assets map[string]*staticAsset) string {
	names := make([]string, 0, len(assets))
	for p := range assets {
		names = append(names, p)
	}
	slices.Sort(names)
	h := sha256.New()
	for _, p := range names {
		_, _ = fmt.Fprintf(h, "%s\x00%s\n", p, assets[p].sri) // a hash never fails
	}
	return hex.EncodeToString(h.Sum(nil))[:buildIDLen]
}

var (
	// assetTagRe matches the start tags Vite writes for the bundle.
	assetTagRe = regexp.MustCompile(`(?is)<(?:script|link)\b[^>]*>`)
	// assetRefRe: a double-quoted src/href to /assets/ (Vite's form).
	assetRefRe = regexp.MustCompile(`(?is)\s(src|href)\s*=\s*"(/assets/[^"?#]+)"`)
	relRe      = regexp.MustCompile(`(?is)\srel\s*=\s*"([^"]*)"`)
	attrRe     = func(name string) *regexp.Regexp { return regexp.MustCompile(`(?is)\s` + name + `(?:\s*=|[\s/>])`) }
	integrityA = attrRe("integrity")
	crossA     = attrRe("crossorigin")
)

// rewriteAssetTags adds integrity="sha384-..." to every script, stylesheet,
// modulepreload and preload tag that references an embedded /assets/ file
// and, with base (http.assets_url), points it at base/assets/... with
// crossorigin="anonymous" (required for SRI on a cross-origin stylesheet;
// Vite already marks its tags crossorigin). A reference to a file missing
// from the build is an error: the page could never load.
func rewriteAssetTags(b []byte, assets map[string]*staticAsset, base string) ([]byte, error) {
	var errs []error
	out := assetTagRe.ReplaceAllFunc(b, func(tag []byte) []byte {
		m := assetRefRe.FindSubmatchIndex(tag)
		if m == nil {
			return tag
		}
		attr, ref := strings.ToLower(string(tag[m[2]:m[3]])), string(tag[m[4]:m[5]])
		isScript := bytes.HasPrefix(bytes.ToLower(tag), []byte("<script"))
		if isScript != (attr == "src") {
			return tag
		}
		if !isScript {
			rel := ""
			if rm := relRe.FindSubmatch(tag); rm != nil {
				rel = strings.ToLower(string(rm[1]))
			}
			if !slices.ContainsFunc(strings.Fields(rel), func(r string) bool {
				return r == "stylesheet" || r == "modulepreload" || r == "preload"
			}) {
				return tag // icons etc. stay on this origin (img-src)
			}
		}
		a := assets[strings.TrimPrefix(ref, "/")]
		if a == nil {
			errs = append(errs, fmt.Errorf("index.html references %s, which is not in the build", ref))
			return tag
		}
		var t bytes.Buffer
		t.Write(tag[:m[4]])
		t.WriteString(htmlEscape(base + ref))
		t.Write(tag[m[5] : len(tag)-1])
		if t.Len() > 0 && t.Bytes()[t.Len()-1] == '/' { // <link ... />
			t.Truncate(t.Len() - 1)
		}
		if !integrityA.Match(tag) {
			t.WriteString(` integrity="` + a.sri + `"`)
		}
		if base != "" && !crossA.Match(tag) {
			t.WriteString(` crossorigin="anonymous"`)
		}
		t.WriteByte('>')
		return t.Bytes()
	})
	return out, errors.Join(errs...)
}

// AssetManifest describes an -export-assets directory (manifest.json).
type AssetManifest struct {
	// Version is the release (main.version); Build the build ID that API
	// responses carry in X-Hush-Build.
	Version string `json:"version"`
	Build   string `json:"build"`
	// Files maps each path below the directory to its SRI value.
	Files map[string]string `json:"files"`
}

// ExportAssets writes the embedded assets/ files of static to dir (exact
// bytes, plus a .gz sibling where gzip helps, for nginx gzip_static) and a
// manifest.json. Hashed file names are immutable: an existing file with the
// same name must have the same content (it is left alone), a different one
// is an error. manifest.json is replaced.
func ExportAssets(static fs.FS, dir, version string) (AssetManifest, error) {
	assets, err := loadAssets(static)
	if err != nil {
		return AssetManifest{}, err
	}
	if len(assets) == 0 {
		return AssetManifest{}, errors.New("the build has no assets/ files (frontend not built?)")
	}
	man := AssetManifest{Version: version, Build: buildID(assets), Files: assetFiles(assets)}
	names := make([]string, 0, len(assets))
	for p := range assets {
		names = append(names, p)
	}
	slices.Sort(names)
	var errs []error
	for _, p := range names {
		a := assets[p]
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if werr := writeImmutable(dst, a.raw, nil); werr != nil {
			errs = append(errs, werr)
			continue
		}
		if a.gz != nil {
			errs = append(errs, writeImmutable(dst+".gz", a.gz, a.raw))
		}
	}
	if jerr := errors.Join(errs...); jerr != nil {
		return man, jerr
	}
	b, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return man, err
	}
	return man, writeReplace(filepath.Join(dir, "manifest.json"), append(b, '\n'))
}

// writeImmutable creates dst with b, or accepts an existing dst with the
// same content. For a .gz file (plain != nil) the same content means the
// same decompressed bytes: another Go version may compress differently.
func writeImmutable(dst string, b, plain []byte) error {
	old, err := os.ReadFile(dst) //nolint:gosec // G304: dst is the operator's export directory plus an embedded asset name
	switch {
	case err == nil:
		if bytes.Equal(old, b) || plain != nil && gunzipEquals(old, plain) {
			return nil
		}
		return fmt.Errorf("%s exists with different content: hashed asset names must be immutable (a corrupt or tampered copy?)", dst)
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return writeReplace(dst, b)
}

func gunzipEquals(gz, plain []byte) bool {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return false
	}
	got, err := io.ReadAll(io.LimitReader(zr, int64(len(plain))+1))
	return err == nil && bytes.Equal(got, plain)
}

// writeReplace writes dst atomically (a temporary file renamed over it),
// world-readable: the files are public and are served by another process
// (nginx, a sync job).
func writeReplace(dst string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { //nolint:gosec // G301: public web assets, read by the web server
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".export-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0o644) //nolint:gosec // G302: public web assets, read by the web server
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		_ = os.Remove(tmp) // best effort: the error that matters is err
	}
	return err
}
