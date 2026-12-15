// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/jpeg"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// webpBytes is a synthetic WebP header of the given chunk kind and size: the
// header is all the check reads.
func webpBytes(kind string, w, h int) []byte {
	b := make([]byte, 30)
	copy(b, "RIFF")
	binary.LittleEndian.PutUint32(b[4:], 22)
	copy(b[8:], "WEBPVP8")
	b[15] = ' '
	switch kind {
	case "VP8 ":
		copy(b[12:], "VP8 ")
		b[23], b[24], b[25] = 0x9d, 0x01, 0x2a
		binary.LittleEndian.PutUint16(b[26:], uint16(w))
		binary.LittleEndian.PutUint16(b[28:], uint16(h))
	case "VP8L":
		copy(b[12:], "VP8L")
		b[20] = 0x2f
		binary.LittleEndian.PutUint32(b[21:], uint32(w-1)|uint32(h-1)<<14)
	case "VP8X":
		copy(b[12:], "VP8X")
		b[24], b[25], b[26] = byte(w-1), byte((w-1)>>8), byte((w-1)>>16)
		b[27], b[28], b[29] = byte(h-1), byte((h-1)>>8), byte((h-1)>>16)
	}
	return b
}

func jpegBytes(w, h int) []byte {
	var b bytes.Buffer
	jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)), nil)
	return b.Bytes()
}

func TestImageInfo(t *testing.T) {
	for _, c := range []struct {
		name string
		b    []byte
		typ  string
		w, h int
		bad  string
	}{
		{"png", pngBytes(30, 20), "image/png", 30, 20, ""},
		{"jpeg", jpegBytes(40, 10), "image/jpeg", 40, 10, ""},
		{"webp lossy", webpBytes("VP8 ", 640, 480), "image/webp", 640, 480, ""},
		{"webp lossless", webpBytes("VP8L", 1000, 700), "image/webp", 1000, 700, ""},
		{"webp extended", webpBytes("VP8X", 5000, 3000), "image/webp", 5000, 3000, ""},
		{"webp bad start code", func() []byte { b := webpBytes("VP8 ", 1, 1); b[24] = 0; return b }(), "", 0, 0, "start code"},
		{"webp bad lossless signature", func() []byte { b := webpBytes("VP8L", 1, 1); b[20] = 0; return b }(), "", 0, 0, "signature"},
		{"webp unknown chunk", func() []byte { b := webpBytes("VP8X", 1, 1); copy(b[12:], "ABCD"); return b }(), "", 0, 0, "no VP8"},
		{"webp truncated", webpBytes("VP8X", 1, 1)[:20], "", 0, 0, "truncated"},
		{"webp longer than the file", func() []byte { b := webpBytes("VP8X", 1, 1); b[4] = 0xff; return b }(), "", 0, 0, "RIFF"},
		{"png truncated", pngBytes(8, 8)[:20], "", 0, 0, "PNG"},
		{"jpeg truncated", jpegBytes(8, 8)[:6], "", 0, 0, "JPEG"},
		{"gif", []byte("GIF89a\x01\x00\x01\x00"), "", 0, 0, "not a JPEG"},
		{"svg", []byte("<svg/>"), "", 0, 0, "not a JPEG"},
		{"empty", nil, "", 0, 0, "not a JPEG"},
	} {
		typ, _, w, h, err := imageInfo(c.b)
		if c.bad != "" {
			if err == nil || !strings.Contains(err.Error(), c.bad) {
				t.Errorf("%s: err = %v, want %q", c.name, err, c.bad)
			}
			continue
		}
		if err != nil || typ != c.typ || w != c.w || h != c.h {
			t.Errorf("%s: %s %dx%d %v", c.name, typ, w, h, err)
		}
	}
}

func FuzzImageInfo(f *testing.F) {
	f.Add(pngBytes(4, 4))
	f.Add(jpegBytes(4, 4))
	f.Add(webpBytes("VP8 ", 8, 8))
	f.Add(webpBytes("VP8L", 8, 8))
	f.Add(webpBytes("VP8X", 8, 8))
	f.Add([]byte("RIFF"))
	f.Fuzz(func(t *testing.T, b []byte) {
		typ, ext, w, h, err := imageInfo(b)
		if err == nil && (typ == "" || ext == "" || w < 0 || h < 0) {
			t.Fatalf("accepted without a type or a size: %q %q %d %d", typ, ext, w, h)
		}
	})
}

// fixtures writes synthetic images into a directory.
type fixtures struct {
	t   *testing.T
	dir string
}

func newFixtures(t *testing.T) *fixtures { return &fixtures{t, t.TempDir()} }

func (f *fixtures) file(name string, b []byte) string {
	p := filepath.Join(f.dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// A background photo without a credit block is refused with the message
// that says the credit is required. The assertion, not a crash, must be
// what fails when that refusal goes missing.
func TestBackgroundCreditNilIsRefused(t *testing.T) {
	fx := newFixtures(t)
	in := &brandingBlock{BackgroundFile: fx.file("bg.jpg", jpegBytes(64, 32))}
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("a photo without credit panicked instead of being refused: %v", r)
			}
		}()
		err = in.buildExtras(&brand{assets: map[string]asset{}})
	}()
	if err == nil || !strings.Contains(err.Error(), "background_credit: required with background_file") {
		t.Fatalf("photo without credit: err = %v, want the 'required with background_file' refusal", err)
	}
}

func TestBrandingExtrasRefusals(t *testing.T) {
	fx := newFixtures(t)
	bg := fx.file("bg.jpg", jpegBytes(64, 32))
	svgLogo := fx.file("logo.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><path d="M0 0h8v8z"/></svg>`))
	badLogo := fx.file("bad.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>`))
	huge := fx.file("huge.jpg", append(jpegBytes(8, 8), bytes.Repeat([]byte{0}, maxBackgroundBytes)...))
	wide := fx.file("wide.png", pngBytes(maxBackgroundSide+1, 1))
	gif := fx.file("a.gif", []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"))
	credit := &backgroundCredit{Text: "Alice Example, CC BY 4.0", URL: "https://photos.example.org/42"}
	links := func(n int) []homeLink {
		var ls []homeLink
		for i := 0; i < n; i++ {
			ls = append(ls, homeLink{Name: "L" + strings.Repeat("x", i), URL: "https://example.org"})
		}
		return ls
	}
	for _, c := range []struct {
		name string
		in   brandingBlock
		bad  string
	}{
		{"everything", brandingBlock{BackgroundFile: bg, BackgroundCredit: credit, LogoFile: svgLogo, Links: links(2)}, ""},
		{"credit without a url", brandingBlock{BackgroundFile: bg, BackgroundCredit: &backgroundCredit{Text: "Bob"}}, ""},
		{"links at the cap", brandingBlock{Links: links(maxBrandLinks)}, ""},
		{"background without credit", brandingBlock{BackgroundFile: bg}, "required with background_file"},
		{"credit without background", brandingBlock{BackgroundCredit: credit}, "no background_file"},
		{"credit text empty", brandingBlock{BackgroundFile: bg, BackgroundCredit: &backgroundCredit{Text: " "}}, "background_credit.text"},
		{"credit text with a newline", brandingBlock{BackgroundFile: bg, BackgroundCredit: &backgroundCredit{Text: "a\nb"}}, "background_credit.text"},
		{"credit text too long", brandingBlock{BackgroundFile: bg, BackgroundCredit: &backgroundCredit{Text: strings.Repeat("a", maxCreditRunes+1)}}, "background_credit.text"},
		{"credit url http", brandingBlock{BackgroundFile: bg, BackgroundCredit: &backgroundCredit{Text: "x", URL: "http://example.org"}}, "background_credit.url"},
		{"credit url javascript", brandingBlock{BackgroundFile: bg, BackgroundCredit: &backgroundCredit{Text: "x", URL: "javascript:alert(1)"}}, "background_credit.url"},
		{"background missing", brandingBlock{BackgroundFile: filepath.Join(fx.dir, "none.jpg"), BackgroundCredit: credit}, "branding.background_file"},
		{"background a directory", brandingBlock{BackgroundFile: fx.dir, BackgroundCredit: credit}, "branding.background_file"},
		{"background too big", brandingBlock{BackgroundFile: huge, BackgroundCredit: credit}, "larger than"},
		{"background too wide", brandingBlock{BackgroundFile: wide, BackgroundCredit: credit}, "pixels"},
		{"background a gif", brandingBlock{BackgroundFile: gif, BackgroundCredit: credit}, "not a JPEG"},
		{"background an svg", brandingBlock{BackgroundFile: svgLogo, BackgroundCredit: credit}, "not a JPEG"},
		{"logo svg with a script", brandingBlock{LogoFile: badLogo}, "branding.logo_file"},
		{"too many links", brandingBlock{Links: links(maxBrandLinks + 1)}, "branding.link"},
		{"link without a name", brandingBlock{Links: []homeLink{{URL: "https://example.org"}}}, "without a name"},
		{"link name with a bidi override", brandingBlock{Links: []homeLink{{Name: "a‮b", URL: "https://example.org"}}}, "name"},
		{"link url http", brandingBlock{Links: []homeLink{{Name: "A", URL: "http://example.org"}}}, "url"},
		{"link url mailto", brandingBlock{Links: []homeLink{{Name: "A", URL: "mailto:a@example.org"}}}, "url"},
	} {
		b, err := (&c.in).build()
		if c.bad == "" {
			if err != nil || b == nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.bad) || !strings.HasPrefix(err.Error(), "branding.") {
			t.Errorf("%s: err = %v, want one naming %q", c.name, err, c.bad)
		}
	}
}

func extrasBrand(t *testing.T) *brand {
	fx := newFixtures(t)
	b, err := (&brandingBlock{
		BackgroundFile:   fx.file("bg.webp", webpBytes("VP8X", 1600, 900)),
		BackgroundCredit: &backgroundCredit{Text: `Alice <b>Example</b> & "co"`, URL: "https://photos.example.org/42?a=1&b=2"},
		LogoFile:         fx.file("lockup.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><path d="M0 0h8v8z"/></svg>`)),
		Links:            []homeLink{{Name: "Charter <i>", URL: "https://example.org/charter"}},
	}).build()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPagesShowThePhotoAndLinks(t *testing.T) {
	b := extrasBrand(t)
	s := &server{cfg: &config{brand: b}}
	for name, data := range samplePages() {
		w := httptest.NewRecorder()
		s.show(w, templateOf(name), data)
		body := w.Body.String()
		if strings.Contains(body, "<style") || strings.Contains(body, " style=") {
			t.Errorf("%s: inline style", name)
		}
		for _, want := range []string{
			`src="` + b.LogoURL + `"`,
			`href="https://example.org/charter" rel="noopener noreferrer">Charter &lt;i&gt;</a>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
		photo := strings.Contains(body, `src="`+b.BackgroundURL+`"`)
		credit := strings.Contains(body, `href="https://photos.example.org/42?a=1&amp;b=2" rel="noopener noreferrer">Alice &lt;b&gt;Example&lt;/b&gt; &amp; &#34;co&#34;</a>`)
		if templateOf(name) == "accountopen" {
			if photo || credit {
				t.Errorf("%s: the auto-submitting page draws the photo", name)
			}
			continue
		}
		if !photo || !credit {
			t.Errorf("%s: photo %v, credit %v", name, photo, credit)
		}
		if strings.Contains(body, "<b>Example") {
			t.Errorf("%s: the credit is not escaped", name)
		}
	}
	// Without a background: none of it.
	s = &server{cfg: &config{brand: defaultBrand}}
	w := httptest.NewRecorder()
	s.show(w, "message", map[string]any{"Msg": "x"})
	for _, no := range []string{"fixed inset-0", "bg."} {
		if strings.Contains(w.Body.String(), no) {
			t.Errorf("a plain brand drew %q", no)
		}
	}
}

func TestPhotoAndLogosAreServed(t *testing.T) {
	b := extrasBrand(t)
	s := &server{cfg: &config{brand: b}}
	for _, u := range []string{b.BackgroundURL, b.LogoURL} {
		r := httptest.NewRequest("GET", u, nil)
		r.SetPathValue("name", strings.TrimPrefix(u, "/assets/"))
		w := httptest.NewRecorder()
		s.asset(w, r)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "image/") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %q", u, w.Code, w.Header())
		}
		if got, want := w.Header().Get("Content-Security-Policy"), "default-src 'none'; sandbox"; got != want {
			t.Errorf("%s: CSP %q, want %q", u, got, want)
		}
	}
	if !strings.HasSuffix(b.LogoURL, ".svg") {
		t.Errorf("logo url %s: an SVG logo is served as .svg", b.LogoURL)
	}
	if !strings.HasSuffix(b.BackgroundURL, ".webp") {
		t.Errorf("background url %s", b.BackgroundURL)
	}
}

func TestConfigBrandingExtras(t *testing.T) {
	c := newConf(t)
	bg := filepath.ToSlash(filepath.Join(c.dir, "bg.jpg"))
	lg := filepath.ToSlash(filepath.Join(c.dir, "lab.png"))
	os.WriteFile(bg, jpegBytes(16, 16), 0o644)
	os.WriteFile(lg, pngBytes(16, 16), 0o644)
	with := func(block string) string { return c.hcl(func(s string) string { return s + block }) }
	cfg, err := c.load(t, with(`
branding {
  background_file = "`+bg+`"
  background_credit {
    text = "Alice Example, CC BY 4.0"
    url  = "https://photos.example.org/42"
  }
  logo_file = "`+lg+`"
  link "Charter" { url = "https://example.org/charter" }
}`))
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.brandView()
	if b.BackgroundURL == "" || b.Credit == nil || len(b.Links) != 1 {
		t.Errorf("brand: %+v", b)
	}
	if _, err := c.load(t, with("branding {\nbackground_file = \""+bg+"\"\n}\n")); err == nil || !strings.Contains(err.Error(), "background_credit") {
		t.Errorf("no credit: %v", err)
	}
}

func BenchmarkSignInPage(b *testing.B) {
	for _, c := range []struct {
		name string
		br   *brand
	}{{"plain", defaultBrand}, {"photo+links", extrasBrandB(b)}} {
		b.Run(c.name, func(b *testing.B) {
			s := &server{cfg: &config{brand: c.br}}
			data := samplePages()["locallogin"]
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				w := httptest.NewRecorder()
				s.show(w, "locallogin", data)
			}
		})
	}
}

func extrasBrandB(b *testing.B) *brand {
	dir := b.TempDir()
	w := func(n string, c []byte) string {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, c, 0o644); err != nil {
			b.Fatal(err)
		}
		return p
	}
	br, err := (&brandingBlock{
		BackgroundFile: w("bg.jpg", jpegBytes(64, 64)), BackgroundCredit: &backgroundCredit{Text: "Alice", URL: "https://photos.example.org/1"},
		Links: []homeLink{{Name: "Charter", URL: "https://example.org/c"}, {Name: "Legal", URL: "https://example.org/l"}},
	}).build()
	if err != nil {
		b.Fatal(err)
	}
	return br
}

// A missing background file is reported as the open error, not as a later
// read failure of a nil file.
func TestReadBackgroundMissingFileIsAnOpenError(t *testing.T) {
	_, _, _, err := readBackground(filepath.Join(t.TempDir(), "absent.jpg"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want fs.ErrNotExist", err)
	}
}

// A read failure (a directory opens, then cannot be read) is the read error,
// not an empty file judged as an image of no known type.
func TestReadBackgroundReadFailureIsNotAnImageError(t *testing.T) {
	_, _, _, err := readBackground(t.TempDir())
	if err == nil {
		t.Fatal("a directory was accepted")
	}
	if strings.Contains(err.Error(), "JPEG") {
		t.Fatalf("err = %v: judged as an image, not reported as a read failure", err)
	}
}
