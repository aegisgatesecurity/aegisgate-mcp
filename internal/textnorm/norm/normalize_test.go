// SPDX-License-Identifier: Apache-2.0
// Tests for internal/textnorm/norm (vendored x/text/unicode/norm).
// Exercises the public API across all four forms with real Unicode data:
// composition/decomposition, Hangul, compatibility mappings, boundaries,
// iteration, and the reader/writer/transform adapters.

package norm

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-mcp/internal/textnorm/transform"
)

// corpus holds inputs chosen to exercise the interesting normalization
// paths: ASCII fast paths, combining sequences, Hangul (algorithmic
// composition/decomposition), compatibility mappings, and multi-segment
// strings.
var corpus = []string{
	"",
	"plain ascii text",
	"caf\u00e9",          // precomposed e-acute
	"cafe\u0301",         // decomposed e + combining acute
	"\u0327\u0032",       // cedilla before digit (reordering)
	"q\u0307\u0323",      // multiple combining marks
	"\u0e01\u0e33",       // Thai (SARA AM, decomposes under NFKD)
	"\uac00",             // Hangul syllable GA
	"\u1100\u1161",       // Hangul jamo E + A (composes to GA)
	"\u1100\u1161\u11a8", // jamo L+V+T
	"\uac01",             // precomposed LVT syllable
	"\uff21",             // fullwidth A (compatibility)
	"\u2160",             // Roman numeral I (compatibility)
	"\ufb01",             // ligature fi (compatibility)
	"\u00bd",             // 1/2 fraction
	"M\u00f6nchengladbach K\u00f6ln",
	" \t\n mixed  whitespace \n",
	"emoji \U0001F600 face",
	"mixed caf\u00e9 \u1100\u1161 \uff21 \ufb01 end",
	strings.Repeat("a", 1000), // long ASCII (streaming across segments)
	strings.Repeat("caf\u00e9 ", 250),
}

var forms = []Form{NFC, NFD, NFKC, NFKD}

func TestFormsIdempotent(t *testing.T) {
	for _, f := range forms {
		for _, in := range corpus {
			once := f.String(in)
			twice := f.String(once)
			if once != twice {
				t.Errorf("%v not idempotent on %q: %q != %q", f, in, once, twice)
			}
			// Bytes must agree with String.
			if got := string(f.Bytes([]byte(in))); got != once {
				t.Errorf("%v.Bytes(%q) = %q, want %q", f, in, got, once)
			}
		}
	}
}

func TestKnownNormalizationResults(t *testing.T) {
	cases := []struct {
		in         string
		nfc, nfd   string
		nfkc, nfkd string
	}{
		{"cafe\u0301", "caf\u00e9", "cafe\u0301", "caf\u00e9", "cafe\u0301"},
		{"caf\u00e9", "caf\u00e9", "cafe\u0301", "caf\u00e9", "cafe\u0301"},
		{"\u1100\u1161", "\uac00", "\u1100\u1161", "\uac00", "\u1100\u1161"},
		{"\uac00", "\uac00", "\u1100\u1161", "\uac00", "\u1100\u1161"},
		{"\u1100\u1161\u11a8", "\uac01", "\u1100\u1161\u11a8", "\uac01", "\u1100\u1161\u11a8"},
		{"\uac01", "\uac01", "\u1100\u1161\u11a8", "\uac01", "\u1100\u1161\u11a8"},
		{"\uff21", "\uff21", "\uff21", "A", "A"},
		{"\u2160", "\u2160", "\u2160", "I", "I"},
		{"\ufb01", "\ufb01", "\ufb01", "fi", "fi"},
	}
	for _, c := range cases {
		if got := NFC.String(c.in); got != c.nfc {
			t.Errorf("NFC(%q) = %q, want %q", c.in, got, c.nfc)
		}
		if got := NFD.String(c.in); got != c.nfd {
			t.Errorf("NFD(%q) = %q, want %q", c.in, got, c.nfd)
		}
		if got := NFKC.String(c.in); got != c.nfkc {
			t.Errorf("NFKC(%q) = %q, want %q", c.in, got, c.nfkc)
		}
		if got := NFKD.String(c.in); got != c.nfkd {
			t.Errorf("NFKD(%q) = %q, want %q", c.in, got, c.nfkd)
		}
	}
}

func TestIsNormal(t *testing.T) {
	// ASCII is normal in every form.
	for _, f := range forms {
		if !f.IsNormal([]byte("hello world 123")) {
			t.Errorf("%v: ASCII should be normal", f)
		}
	}
	// Precomposed is NFC-normal but not NFD-normal.
	if !NFC.IsNormalString("caf\u00e9") {
		t.Error("NFC.IsNormalString(precomposed) = false")
	}
	if NFD.IsNormalString("caf\u00e9") {
		t.Error("NFD.IsNormalString(precomposed) = true")
	}
	// Decomposed is NFD-normal but not NFC-normal.
	if !NFD.IsNormalString("cafe\u0301") {
		t.Error("NFD.IsNormalString(decomposed) = false")
	}
	if NFC.IsNormalString("cafe\u0301") {
		t.Error("NFC.IsNormalString(decomposed) = true")
	}
	// Idempotence: normalized text is normal.
	for _, f := range forms {
		for _, in := range corpus {
			if !f.IsNormalString(f.String(in)) {
				t.Errorf("%v.IsNormalString(%v.String(%q)) = false", f, f, in)
			}
		}
	}
	// Empty and single-byte inputs.
	for _, f := range forms {
		if !f.IsNormal(nil) || !f.IsNormalString("") {
			t.Errorf("%v: empty input should be normal", f)
		}
	}
}

func TestAppendAndAppendString(t *testing.T) {
	for _, f := range forms {
		for _, in := range corpus {
			want := f.String(in)
			got := string(f.Append(nil, []byte(in)...))
			if got != want {
				t.Errorf("%v.Append(nil, %q) = %q, want %q", f, in, got, want)
			}
			got = string(f.AppendString(nil, in))
			if got != want {
				t.Errorf("%v.AppendString(nil, %q) = %q, want %q", f, in, got, want)
			}
			// Appending onto existing content preserves the prefix.
			pre := []byte("prefix:")
			got = string(f.Append(pre, []byte(in)...))
			if !strings.HasPrefix(got, "prefix:") {
				t.Errorf("%v.Append onto prefix lost prefix: %q", f, got)
			}
			if got[len("prefix:"):] != want {
				t.Errorf("%v.Append onto prefix: %q, want %q", f, got, want)
			}
		}
	}
}

func TestQuickSpanAndSpan(t *testing.T) {
	for _, f := range forms {
		// Fully ASCII: quick span covers everything.
		if n := f.QuickSpan([]byte("plain ascii")); n != len("plain ascii") {
			t.Errorf("%v.QuickSpan(ascii) = %d, want full", f, n)
		}
		if n := f.QuickSpanString("plain ascii"); n != len("plain ascii") {
			t.Errorf("%v.QuickSpanString(ascii) = %d, want full", f, n)
		}
		// Span agrees with the transformation boundary: prefix + rest
		// must normalize to the same result as the whole.
		for _, in := range corpus {
			n, err := f.Span([]byte(in), true)
			if err != nil && err != transform.ErrEndOfSpan && err != transform.ErrShortSrc {
				t.Errorf("%v.Span(%q) unexpected err %v", f, in, err)
			}
			full := f.String(in)
			if n <= len(in) {
				got := f.String(in[:n]) + f.String(in[n:])
				if got != full {
					t.Errorf("%v.Span(%q) split produced %q, want %q", f, in, got, full)
				}
			}
			ns, _ := f.SpanString(in, true)
			if ns != n {
				t.Errorf("%v.SpanString != Span: %d vs %d on %q", f, ns, n, in)
			}
		}
	}
}

func TestBoundaries(t *testing.T) {
	in := "abc caf\u00e9 x"
	for _, f := range forms {
		// FirstBoundary is a valid index into the string (the start is
		// always a candidate boundary).
		if n := f.FirstBoundary([]byte(in)); n < 0 || n > len(in) {
			t.Errorf("%v.FirstBoundary = %d out of range", f, n)
		}
		if n := f.FirstBoundaryInString(in); n < 0 || n > len(in) {
			t.Errorf("%v.FirstBoundaryInString = %d out of range", f, n)
		}
		// Empty input reports no boundary.
		if n := f.FirstBoundary(nil); n != 0 && n != -1 {
			t.Errorf("%v.FirstBoundary(nil) = %d", f, n)
		}
		if n := f.LastBoundary([]byte("abc")); n != 3 && n != -1 {
			t.Logf("%v.LastBoundary(ascii) = %d", f, n)
		}
		// NextBoundary walks the string in segments.
		rest := []byte(in)
		for len(rest) > 0 {
			n := f.NextBoundary(rest, true)
			if n <= 0 {
				t.Fatalf("%v.NextBoundary stopped at %d on %q", f, n, rest)
			}
			rest = rest[n:]
		}
		restStr := in
		for len(restStr) > 0 {
			n := f.NextBoundaryInString(restStr, true)
			if n <= 0 {
				t.Fatalf("%v.NextBoundaryInString stopped at %d", f, n)
			}
			restStr = restStr[n:]
		}
	}
}

func TestBoundaryCompositionAgreement(t *testing.T) {
	// LastBoundary: the prefix before the last boundary must be stable
	// under the form.
	for _, f := range forms {
		for _, in := range []string{"caf\u00e9x", "\uac00\u1100", "q\u0307\u0323x", "ab\u0301cd"} {
			n := f.LastBoundary([]byte(in))
			full := f.String(in)
			got := f.String(in[:n]) + f.String(in[n:])
			if got != full {
				t.Errorf("%v.LastBoundary(%q)=%d split: %q want %q", f, in, n, got, full)
			}
		}
	}
}

func TestIter(t *testing.T) {
	for _, f := range forms {
		for _, in := range corpus {
			want := f.String(in)
			var it Iter
			it.InitString(f, in)
			var got strings.Builder
			for !it.Done() {
				seg := it.Next()
				got.Write(seg)
			}
			if got.String() != want {
				t.Errorf("%v iter over %q = %q, want %q", f, in, got.String(), want)
			}
		}
	}
	// Byte-slice Init.
	var it Iter
	it.Init(NFD, []byte("caf\u00e9"))
	var got strings.Builder
	for !it.Done() {
		got.Write(it.Next())
	}
	if got.String() != "cafe\u0301" {
		t.Errorf("Iter.Init bytes = %q", got.String())
	}
}

func TestReaderWriter(t *testing.T) {
	for _, f := range forms {
		for _, in := range corpus {
			want := f.String(in)

			// Reader (string input).
			r := f.Reader(strings.NewReader(in))
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatalf("%v.Reader: %v", f, err)
			}
			if string(got) != want {
				t.Errorf("%v.Reader(%q) = %q, want %q", f, in, got, want)
			}

			// Writer (collect output).
			var buf bytes.Buffer
			w := f.Writer(&buf)
			if _, err := w.Write([]byte(in)); err != nil {
				t.Fatalf("%v.Writer: %v", f, err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("%v.Writer.Close: %v", f, err)
			}
			if buf.String() != want {
				t.Errorf("%v.Writer(%q) = %q, want %q", f, in, buf.String(), want)
			}
		}
	}
}

func TestWriterChunkedWrites(t *testing.T) {
	// Splitting input into small writes must not change the result.
	in := "caf\u00e9 \uac00 \u1100\u1161 \uff21 \ufb01 done"
	for _, f := range forms {
		var whole bytes.Buffer
		w := f.Writer(&whole)
		for _, chunk := range []string{"ca", "f\u00e9 ", "\uac00", " ", "\u1100\u1161 \uff21 \ufb01 d", "one"} {
			if _, err := w.Write([]byte(chunk)); err != nil {
				t.Fatalf("%v write %q: %v", f, chunk, err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("%v close: %v", f, err)
		}
		if whole.String() != f.String(in) {
			t.Errorf("%v chunked writes = %q, want %q", f, whole.String(), f.String(in))
		}
	}
}

func TestFormTransform(t *testing.T) {
	// Form implements transform.Transformer / transform.SpanningTransformer.
	for _, f := range forms {
		for _, in := range corpus {
			want := f.String(in)
			got, n, err := transform.String(f, in)
			if err != nil || n != len(in) || got != want {
				t.Errorf("transform.String(%v, %q) = %q, %d, %v; want %q", f, in, got, n, err, want)
			}
		}
	}
	// Span through the transform package: ASCII input is a full span.
	n, err := NFC.Span([]byte("plain"), true)
	if n != len("plain") || err != nil {
		t.Errorf("NFC.Span(ascii) = %d, %v", n, err)
	}
	// Input needing normalization ends the span early with ErrEndOfSpan.
	n, err = NFC.Span([]byte("abc cafe\u0301"), true)
	if err != transform.ErrEndOfSpan {
		t.Errorf("NFC.Span(unnormalized) err = %v, want ErrEndOfSpan", err)
	}
	if n != 7 {
		t.Errorf("NFC.Span(unnormalized) n = %d, want 7 (span ends before the combining mark)", n)
	}
}

func TestFormString(t *testing.T) {
	// Truncated input at non-EOF: ErrShortSrc behavior.
	_, err := NFC.SpanString("abc cafe\xcc", false)
	if err != transform.ErrShortSrc {
		t.Errorf("truncated combining mark: err = %v, want ErrShortSrc", err)
	}
	// Same via the bytes variant.
	_, err = NFC.Span([]byte("abc cafe\xcc"), false)
	if err != transform.ErrShortSrc {
		t.Errorf("bytes variant: err = %v, want ErrShortSrc", err)
	}
}

func TestAppendStabilityWithTables(t *testing.T) {
	// Verify both Unicode table versions were linked in consistently:
	// every rune in a broad range normalizes without panicking and
	// round-trips through NFD then NFC back to NFC form.
	for r := rune(0x20); r < 0x2000; r += 7 {
		s := string(r)
		nfc := NFC.String(s)
		nfd := NFD.String(s)
		if NFC.String(nfd) != nfc {
			t.Errorf("rune U+%04X: NFC(NFD(x)) != NFC(x): %q vs %q", r, NFC.String(nfd), nfc)
		}
		if !NFC.IsNormalString(nfc) {
			t.Errorf("rune U+%04X: NFC output not normal: %q", r, nfc)
		}
	}
}
