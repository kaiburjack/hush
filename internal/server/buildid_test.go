package server

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// The Vite build computes the build ID itself (web/src/lib/buildId.ts, for
// a separately hosted UI's <meta name="hush-build">): both implementations
// must give testdata/buildid's ID, which web/src/lib/buildId.test.ts checks
// on the JavaScript side.
func TestBuildIDFixture(t *testing.T) {
	t.Parallel()

	assets, err := loadAssets(os.DirFS("../../testdata/buildid"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../testdata/buildid/build-id.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got := buildID(assets); got != strings.TrimSpace(string(want)) || len(assets) != 4 {
		t.Fatalf("build ID %q over %d assets, testdata/buildid/build-id.txt says %q", got, len(assets), want)
	}
}

// A built web/dist carries the ID the Vite build computed: it must equal the
// server's (both hash the same assets/ files). Skipped for the placeholder
// index.html Go-only builds use (make web-stub).
func TestBuildIDMatchesViteBuild(t *testing.T) {
	t.Parallel()

	dist := os.DirFS("../../web/dist")
	html, err := os.ReadFile("../../web/dist/index.html")
	if err != nil {
		t.Skip("web/dist not built")
	}
	tag := buildMetaRe.Find(html)
	if tag == nil {
		if bytes.Contains(html, []byte("hush-web-stub")) {
			t.Skip("web/dist is the placeholder (make web-stub)")
		}
		t.Fatal(`web/dist/index.html has no <meta name="hush-build"> (web/vite.config.ts writes it)`)
	}
	assets, err := loadAssets(dist)
	if err != nil {
		t.Fatal(err)
	}
	m := buildContentRe.FindSubmatch(tag)
	if len(m) != 2 || string(m[1]) != buildID(assets) {
		t.Fatalf("Vite wrote %s, the server computes %q", tag, buildID(assets))
	}
}

// index.html names exactly one build: the build's own tag is kept when it
// agrees, replaced when it doesn't, and added when missing.
func TestIndexBuildMeta(t *testing.T) {
	t.Parallel()

	fsys := viteFS(viteIndex)
	srv, err := assetServer(t, fsys, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := srv.buildID
	own := `<meta name="hush-build" content="` + id + `">`
	for name, tag := range map[string]string{
		"none":       "",
		"agrees":     own,
		"agrees, />": `<meta name="hush-build" content="` + id + `" />`,
		"disagrees":  `<meta name="hush-build" content="0123456789ab">`,
		"twice":      `<meta content="0123456789ab" name="hush-build"><meta name="hush-build" content="` + id + `">`,
	} {
		fsys := viteFS(strings.Replace(viteIndex, "<title>", tag+"<title>", 1))
		srv, err := assetServer(t, fsys, nil)
		if err != nil {
			t.Fatal(err)
		}
		html := get(srv, "/").Body.String()
		tags := buildMetaRe.FindAllString(html, -1)
		if len(tags) != 1 || buildContentRe.FindStringSubmatch(tags[0])[1] != id {
			t.Errorf("%s: build tags %q, want one naming %s", name, tags, id)
		}
		if name == "agrees, />" && tags[0] != `<meta name="hush-build" content="`+id+`" />` {
			t.Errorf("an agreeing tag was rewritten: %s", tags[0])
		}
	}
}
