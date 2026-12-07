// SPDX-License-Identifier: Apache-2.0
// White-box tests for internal/textnorm/norm internals: Properties API,
// reorderBuffer, streamSafe state machine, boundary helpers, Iter
// dispatch paths (Hangul, CGJ overflow, multi-segment decompositions),
// and the transform/writer error paths.

package norm

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-mcp/internal/textnorm/transform"
)

// ---------------------------------------------------------------------
// Properties API
// ---------------------------------------------------------------------

func TestPropertiesAPI(t *testing.T) {
	// ASCII rune: size 1, no combining class.
	p := NFC.Properties([]byte("a"))
	if p.Size() != 1 {
		t.Errorf("ASCII Size = %d, want 1", p.Size())
	}
	if p.CCC() != 0 {
		t.Errorf("ASCII CCC = %d, want 0", p.CCC())
	}
	if p.LeadCCC() != 0 || p.TrailCCC() != 0 {
		t.Errorf("ASCII lead/trail CCC = %d/%d", p.LeadCCC(), p.TrailCCC())
	}
	if p.BoundaryBefore() != true {
		t.Error("ASCII should be BoundaryBefore")
	}

	// Combining acute: ccc == 230.
	p = NFD.PropertiesString("\u0301")
	if p.CCC() != 230 {
		t.Errorf("U+0301 CCC = %d, want 230", p.CCC())
	}
	if p.Size() != 2 {
		t.Errorf("U+0301 Size = %d, want 2", p.Size())
	}
	if p.BoundaryBefore() {
		t.Error("combining mark should not be BoundaryBefore")
	}

	// Decomposition of a precomposed rune under NFD.
	p = NFD.Properties([]byte("\u00e9"))
	d := p.Decomposition()
	if string(d) != "e\u0301" {
		t.Errorf("NFD decomposition of U+00E9 = %q, want %q", d, "e\u0301")
	}
	// Under NFC the precomposed form still carries its (canonical)
	// decomposition mapping for verification purposes.
	p = NFC.Properties([]byte("\u00e9"))
	if d := p.Decomposition(); len(d) == 0 {
		t.Error("NFC Properties of U+00E9 lost its decomposition mapping")
	}
	// A combining mark composes backward with the preceding starter.
	if !NFC.Properties([]byte("\u0301")).combinesBackward() {
		t.Error("U+0301 should combine backward")
	}
	if !NFC.Properties([]byte("a")).combinesForward() {
		t.Error("'a' should combine forward under NFC")
	}

	// Multi-segment decomposition flag: U+FDFA decomposes with
	// starters inside (compatibility form).
	pk := NFKD.Properties([]byte("\ufdfa"))
	if !pk.multiSegment() {
		t.Error("U+FDFA should be a multi-segment decomposition under NFKD")
	}

	// Fullwidth A under NFC has no decomposition; under NFKC it maps to A.
	pk = NFKC.Properties([]byte("\uff21"))
	if string(pk.Decomposition()) != "A" {
		t.Errorf("NFKC decomposition of U+FF21 = %q, want %q", pk.Decomposition(), "A")
	}
}

// ---------------------------------------------------------------------
// reorderBuffer internals
// ---------------------------------------------------------------------

func TestReorderBufferFlush(t *testing.T) {
	// Insert every rune of a precomposed string under NFD and flush:
	// the result must equal NFD of the input.
	src := []byte("caf\u00e9 q\u0307")
	var rb reorderBuffer
	rb.init(NFD, src)
	rb.setFlusher(nil, appendFlush)
	for i := 0; i < rb.nsrc; {
		info := rb.f.info(rb.src, i)
		rb.insertUnsafe(rb.src, i, info)
		i += int(info.size)
	}
	if rb.nrune == 0 {
		t.Fatal("nothing inserted")
	}
	// Runes already flushed by insertDecomposed went to rb.out; the
	// remainder comes from flush.
	out := append(rb.out, rb.flush(nil)...)
	if string(out) != NFD.String(string(src)) {
		t.Errorf("flush = %q, want %q", out, NFD.String(string(src)))
	}
	// flush resets the buffer.
	if rb.nrune != 0 || rb.nbyte != 0 {
		t.Errorf("flush did not reset: nrune=%d nbyte=%d", rb.nrune, rb.nbyte)
	}
}

func TestReorderBufferFlushCopy(t *testing.T) {
	var rb reorderBuffer
	rb.initString(NFD, "caf\u00e9")
	rb.setFlusher(nil, appendFlush)
	for i := 0; i < rb.nsrc; {
		info := rb.f.info(rb.src, i)
		rb.insertUnsafe(rb.src, i, info)
		i += int(info.size)
	}
	buf := make([]byte, 64)
	n := rb.flushCopy(buf)
	if string(append(rb.out, buf[:n]...)) != NFD.String("caf\u00e9") {
		t.Errorf("flushCopy = %q", append(rb.out, buf[:n]...))
	}
	if rb.nrune != 0 {
		t.Error("flushCopy did not reset")
	}
}

func TestReorderBufferInsertCGJ(t *testing.T) {
	// insertCGJ adds the Combining Grapheme Joiner (U+034F) to the
	// buffer; flushing must surface it in the output.
	var rb reorderBuffer
	rb.init(NFD, []byte("a"))
	rb.setFlusher(nil, appendFlush)
	info := rb.f.info(rb.src, 0)
	rb.insertUnsafe(rb.src, 0, info)
	rb.insertCGJ()
	out := rb.flush(nil)
	if !strings.Contains(string(out), "\u034f") {
		t.Errorf("CGJ missing from flushed output: %q", out)
	}
}

func TestStreamSafe(t *testing.T) {
	var ss streamSafe
	starter := NFD.Properties([]byte("a"))
	mark := NFD.Properties([]byte("\u0301"))

	ss.first(starter)
	if got := ss.next(mark); got != ssSuccess {
		t.Errorf("next(mark) = %v, want ssSuccess", got)
	}
	if ss.isMax() {
		t.Error("ss should not be max after one mark")
	}
	// Fill to the maximum number of non-starters.
	for i := 1; i < maxNonStarters; i++ {
		ss.next(mark)
	}
	if !ss.isMax() {
		t.Error("ss should be max after maxNonStarters marks")
	}
	// Overflow is reported once at the limit.
	if got := ss.next(mark); got != ssOverflow {
		t.Errorf("next at max = %v, want ssOverflow", got)
	}
	// A starter resets the count.
	ss = streamSafe(maxNonStarters)
	if got := ss.next(starter); got != ssStarter {
		t.Errorf("next(starter) at max = %v, want ssStarter", got)
	}
	// backwards accumulates trailing non-starters when traversing a
	// string backwards; it reports a starter boundary.
	ss = 0
	if got := ss.backwards(mark); got != ssSuccess {
		t.Errorf("backwards(mark) = %v, want ssSuccess", got)
	}
	if got := ss.backwards(starter); got != ssStarter {
		t.Errorf("backwards(starter) = %v, want ssStarter", got)
	}
	// Overflow is detected in the backwards direction too.
	ss = streamSafe(maxNonStarters)
	if got := ss.backwards(mark); got != ssOverflow {
		t.Errorf("backwards at max = %v, want ssOverflow", got)
	}
}

// ---------------------------------------------------------------------
// IsNormal deep paths
// ---------------------------------------------------------------------

func TestIsNormalDeepCompare(t *testing.T) {
	// Composition-candidate sequences go through the reorderBuffer and
	// byte comparison path (cmpNormalBytes).
	if NFC.IsNormalString("q\u0307\u0323") {
		t.Error("q + dot above + dot below is not NFC-normal (canonical reorder needed)")
	}
	// The same marks in canonical CCC order ARE NFD-normal (but still
	// not NFC-normal).
	if !NFD.IsNormalString("q\u0323\u0307") {
		t.Error("NFD of canonically ordered sequence should be normal")
	}
	// A real composition candidate is not NFC-normal.
	if NFC.IsNormalString("a\u0301") {
		t.Error("a + combining acute is not NFC-normal")
	}
	// Long strings force multiple quickSpan iterations.
	long := strings.Repeat("cafe\u0301 ", 400)
	if NFC.IsNormalString(long) {
		t.Error("long decomposed string is not NFC-normal")
	}
	if !NFD.IsNormalString(long) {
		t.Error("long decomposed string is NFD-normal")
	}
	if !NFC.IsNormalString(strings.Repeat("caf\u00e9 ", 400)) {
		t.Error("long precomposed string is NFC-normal")
	}
	// Bytes and string variants agree on truncated UTF-8 input.
	in := []byte("caf\xcc")
	if NFC.IsNormal(in) != NFC.IsNormalString(string(in)) {
		t.Error("IsNormal bytes/string disagreement on truncated input")
	}
}

// ---------------------------------------------------------------------
// Append merge paths (patchTail / decomposeToLastBoundary)
// ---------------------------------------------------------------------

func TestAppendMergePaths(t *testing.T) {
	for _, f := range forms {
		// Appending a combining mark to already-normalized output must
		// merge with the trailing segment.
		prefix := f.String("cafe")
		got := string(f.AppendString([]byte(prefix), "\u0301 tail"))
		want := f.String("cafe\u0301 tail")
		if got != want {
			t.Errorf("%v append merge = %q, want %q", f, got, want)
		}

		// Appending more normal content stays normal.
		got = string(f.AppendString([]byte(prefix), " follows"))
		if got != f.String("cafe follows") {
			t.Errorf("%v append normal = %q", f, got)
		}

		// Bytes variant with a leading combining mark.
		got = string(f.Append([]byte(prefix), []byte("\u0301 end")...))
		if got != f.String("cafe\u0301 end") {
			t.Errorf("%v append bytes merge = %q, want %q", f, got, f.String("cafe\u0301 end"))
		}

		// Merging onto invalid trailing bytes: the buffer keeps the
		// malformed tail bytes verbatim.
		got = string(f.AppendString([]byte("pre\xcc"), "fix"))
		if !strings.HasPrefix(got, "pre") || !strings.HasSuffix(got, "fix") {
			t.Errorf("%v append onto invalid tail = %q", f, got)
		}
	}
}

// ---------------------------------------------------------------------
// Boundary helpers with truncated input
// ---------------------------------------------------------------------

func TestBoundaryTruncated(t *testing.T) {
	for _, f := range forms {
		// Truncated combining sequence without atEOF: NextBoundary
		// must not consume past the incomplete rune.
		in := []byte("abc cafe\xcc")
		n := f.NextBoundary(in, false)
		if n > len(in) {
			t.Errorf("%v.NextBoundary out of range: %d", f, n)
		}
		ns := f.NextBoundaryInString(string(in), false)
		if ns > len(in) {
			t.Errorf("%v.NextBoundaryInString out of range: %d", f, ns)
		}
		// LastBoundary on truncated and combining-only tails.
		if got := f.LastBoundary([]byte("abc cafe\xcc")); got > 7 {
			t.Errorf("%v.LastBoundary(truncated) = %d", f, got)
		}
		if got := f.LastBoundary([]byte("a\u0301")); got < 0 || got > 3 {
			t.Errorf("%v.LastBoundary(combining) = %d", f, got)
		}
	}
}

// ---------------------------------------------------------------------
// Iter dispatch paths
// ---------------------------------------------------------------------

func TestIterHangulRun(t *testing.T) {
	// Consecutive Hangul syllables under NFD: after the first syllable
	// the iterator switches to nextHangul.
	in := "\uac00\uac01\uac02"
	var it Iter
	it.InitString(NFD, in)
	var got strings.Builder
	segs := 0
	for !it.Done() {
		seg := it.Next()
		if len(seg) == 0 {
			t.Fatal("empty segment")
		}
		got.Write(seg)
		segs++
	}
	if got.String() != NFD.String(in) {
		t.Errorf("iter Hangul = %q, want %q", got.String(), NFD.String(in))
	}
	if segs < 3 {
		t.Errorf("segments = %d, want >= 3", segs)
	}
}

func TestIterCGJOverflow(t *testing.T) {
	// A long sequence of non-starters exceeds the stream-safe limit and
	// forces a CGJ insertion in both decomposing and composing iters.
	marks := strings.Repeat("\u0315\u0316\u0317\u0318", 12) // 48 marks
	in := "a" + marks + "b"
	for _, f := range []Form{NFD, NFC, NFKD, NFKC} {
		var it Iter
		it.InitString(f, in)
		var got strings.Builder
		for !it.Done() {
			got.Write(it.Next())
		}
		if got.String() != f.String(in) {
			t.Errorf("%v iter CGJ = %q, want %q", f, got.String(), f.String(in))
		}
		if !strings.Contains(got.String(), "\u034f") {
			t.Errorf("%v iter CGJ: no grapheme joiner in output %q", f, got.String())
		}
	}
}

func TestIterMultiSegment(t *testing.T) {
	// U+FDFA has a multi-segment compatibility decomposition.
	for _, tc := range []struct {
		f  Form
		in string
	}{
		{NFKD, "\ufdfa"},
		{NFKC, "\ufdfa"},
		{NFKD, "x\ufdfa y"},
		{NFKC, "x\ufdfa y"},
	} {
		var it Iter
		it.InitString(tc.f, tc.in)
		var got strings.Builder
		segs := 0
		for !it.Done() {
			got.Write(it.Next())
			segs++
		}
		if got.String() != tc.f.String(tc.in) {
			t.Errorf("%v iter multi(%q) = %q, want %q", tc.f, tc.in, got.String(), tc.f.String(tc.in))
		}
		if segs < 2 {
			t.Errorf("%v iter multi(%q): segments = %d, want >= 2", tc.f, tc.in, segs)
		}
	}
}

func TestIterSeekAndPos(t *testing.T) {
	in := "abc caf\u00e9 def"
	var it Iter
	it.InitString(NFD, in)

	if it.Pos() != 0 {
		t.Errorf("Pos() = %d, want 0", it.Pos())
	}
	// Seek to a boundary in the middle.
	n, err := it.Seek(4, 0)
	if err != nil || n != 4 {
		t.Errorf("Seek(4, 0) = %d, %v", n, err)
	}
	if it.Pos() != 4 {
		t.Errorf("Pos after seek = %d", it.Pos())
	}
	// Relative seek.
	if _, err := it.Seek(1, 1); err != nil {
		t.Errorf("Seek(1, 1): %v", err)
	}
	// Seek from end beyond the input marks done.
	if _, err := it.Seek(-1000, 2); err == nil {
		t.Error("Seek(-1000, 2) should error")
	}
	if _, err := it.Seek(1, 99); err == nil {
		t.Error("Seek invalid whence should error")
	}
	n, err = it.Seek(10000, 0)
	if err != nil {
		t.Errorf("Seek beyond end: %v", err)
	}
	if !it.Done() {
		t.Error("iterator should be done after seeking past end")
	}
	// Next on a done iterator returns nil (nextDone).
	if seg := it.Next(); seg != nil {
		t.Errorf("Next after Done = %q, want nil", seg)
	}
	// Bytes-based init with seek back to start.
	it2 := Iter{}
	it2.Init(NFD, []byte(in))
	if _, err := it2.Seek(0, 0); err != nil {
		t.Errorf("Seek on bytes iter: %v", err)
	}
	var got strings.Builder
	for !it2.Done() {
		got.Write(it2.Next())
	}
	if got.String() != NFD.String(in) {
		t.Errorf("bytes iter after seek = %q", got.String())
	}
}

// ---------------------------------------------------------------------
// Form.Transform edge cases
// ---------------------------------------------------------------------

func TestFormTransformEdges(t *testing.T) {
	// Reset is part of the Transformer contract (no-op for Form).
	NFC.Reset()

	// Destination too small: ErrShortDst with partial progress.
	dst := make([]byte, 2)
	nDst, nSrc, err := NFC.Transform(dst, []byte("hello"), true)
	if err != transform.ErrShortDst {
		t.Errorf("short dst: err = %v, want ErrShortDst", err)
	}
	if nDst == 0 || nDst > len(dst) || nSrc != nDst {
		t.Errorf("short dst: nDst=%d nSrc=%d (dst len 2)", nDst, nSrc)
	}

	// Truncated source without atEOF: ErrShortSrc.
	_, _, err = NFC.Transform(make([]byte, 16), []byte("caf\xcc"), false)
	if err != transform.ErrShortSrc {
		t.Errorf("truncated src: err = %v, want ErrShortSrc", err)
	}

	// Transform that needs normalization into a small dst still
	// makes progress across calls.
	var out []byte
	src := []byte("caf\u00e9 caf\u00e9 caf\u00e9")
	for len(src) > 0 {
		chunk := make([]byte, 4)
		nDst, nSrc, terr := NFC.Transform(chunk, src, len(src) <= 4)
		out = append(out, chunk[:nDst]...)
		src = src[nSrc:]
		if nSrc == 0 && terr == transform.ErrShortDst {
			// Cannot make progress: would loop forever.
			t.Fatalf("no progress in Transform")
		}
	}
	if string(out) != NFC.String("caf\u00e9 caf\u00e9 caf\u00e9") {
		t.Errorf("chunked Transform = %q", out)
	}
}

// ---------------------------------------------------------------------
// Writer error and boundary paths
// ---------------------------------------------------------------------

type failWriter struct{ fail bool }

var errFailWriter = errors.New("fail writer")

func (w *failWriter) Write(p []byte) (int, error) {
	if w.fail {
		return 0, errFailWriter
	}
	return len(p), nil
}

func TestWriterErrorPaths(t *testing.T) {
	// Underlying writer failure surfaces from Write.
	fw := &failWriter{fail: true}
	w := NFC.Writer(fw)
	if _, err := w.Write([]byte("some data")); err != errFailWriter {
		t.Errorf("Write err = %v, want %v", err, errFailWriter)
	}

	// Close with buffered bytes surfaces the error too.
	w = NFC.Writer(fw)
	if _, err := w.Write([]byte("a\u0301")); err != nil {
		t.Fatalf("buffered write: %v", err)
	}
	if err := w.Close(); err != errFailWriter {
		t.Errorf("Close err = %v, want %v", err, errFailWriter)
	}

	// A trailing combining sequence is retained across Write calls
	// (lastBoundary == -1 path) and flushed by Close.
	var buf strings.Builder
	ok := &strWriter{b: &buf}
	w = NFC.Writer(ok)
	if _, err := w.Write([]byte("cafe\u0301")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// The writer emits the complete prefix up to the last boundary and
	// retains the trailing segment for the next write / Close.
	if buf.String() != "caf" {
		t.Errorf("partial flush = %q, want %q", buf.String(), "caf")
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if buf.String() != "caf\u00e9" {
		t.Errorf("flushed = %q, want %q", buf.String(), "caf\u00e9")
	}

	// A write consisting only of non-starters has no boundary to emit:
	// everything is retained until Close.
	buf.Reset()
	w = NFC.Writer(&strWriter{b: &buf})
	if _, err := w.Write([]byte("\u0301\u0301")); err != nil {
		t.Fatalf("marks write: %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("marks flushed early: %q", buf.String())
	}
	if err := w.Close(); err != nil {
		t.Fatalf("marks close: %v", err)
	}
	if buf.String() != "\u0301\u0301" {
		t.Errorf("marks flushed = %q", buf.String())
	}

	// Large write (> 4000-byte chunk) keeps the unnormalized tail in
	// the buffer across chunk boundaries.
	buf.Reset()
	w = NFC.Writer(&strWriter{b: &buf})
	long := strings.Repeat("x", 3998) + "e\u0301y"
	if _, err := w.Write([]byte(long)); err != nil {
		t.Fatalf("long write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("long close: %v", err)
	}
	want := NFC.String(long)
	if buf.String() != want {
		t.Errorf("long write = %q..., want %q...", buf.String()[:20], want[:20])
	}
}

type strWriter struct{ b *strings.Builder }

func (w *strWriter) Write(p []byte) (int, error) {
	w.b.Write(p)
	return len(p), nil
}

// ---------------------------------------------------------------------
// Broad trie sweep
// ---------------------------------------------------------------------

func TestTrieSweep(t *testing.T) {
	// Sample a broad range of runes through NFKD to walk the trie
	// lookup paths for 2-, 3-, and 4-byte encodings.
	for r := rune(0x80); r < 0x10000; r += 13 {
		s := string(r)
		got := NFKD.String(s)
		if !NFKD.IsNormalString(got) {
			t.Fatalf("rune U+%04X: NFKD output not normal: %q", r, got)
		}
	}
	for r := rune(0x10000); r < 0x30000; r += 997 {
		s := string(r)
		if NFKC.String(s) == "" {
			t.Fatalf("rune U+%04X: empty NFKC", r)
		}
	}
}

// ---------------------------------------------------------------------
// Additional branch coverage: boundary helpers, IsNormal bytes deep
// path, Hangul composition, patchTail with ill-formed tails.
// ---------------------------------------------------------------------

func TestFirstBoundaryBranches(t *testing.T) {
	for _, f := range forms {
		// Input consisting only of combining marks has no boundary.
		if got := f.FirstBoundary([]byte("\u0301\u0301")); got != -1 {
			t.Errorf("%v.FirstBoundary(marks only) = %d, want -1", f, got)
		}
		// Invalid lead byte.
		if got := f.FirstBoundary([]byte("\xcc")); got != -1 {
			t.Errorf("%v.FirstBoundary(invalid byte) = %d, want -1", f, got)
		}
		// Position 0 is always the first boundary for a starter-led
		// input (including one with a trailing combining sequence).
		if got := f.FirstBoundary([]byte("a\u0301")); got != 0 {
			t.Errorf("%v.FirstBoundary(a+mark) = %d, want 0", f, got)
		}
		if got := f.FirstBoundary([]byte("ab")); got != 0 {
			t.Errorf("%v.FirstBoundary(ab) = %d, want 0", f, got)
		}
	}
}

func TestNextBoundaryBranches(t *testing.T) {
	for _, f := range forms {
		if got := f.NextBoundary(nil, true); got != 0 {
			t.Errorf("%v.NextBoundary(empty, true) = %d, want 0", f, got)
		}
		if got := f.NextBoundary(nil, false); got != -1 {
			t.Errorf("%v.NextBoundary(empty, false) = %d, want -1", f, got)
		}
		if got := f.NextBoundary([]byte("\xcc"), true); got != 1 {
			t.Errorf("%v.NextBoundary(invalid, true) = %d, want 1", f, got)
		}
		if got := f.NextBoundary([]byte("\xcc"), false); got != -1 {
			t.Errorf("%v.NextBoundary(invalid, false) = %d, want -1", f, got)
		}
		// The first boundary is between the two ASCII starters.
		if got := f.NextBoundary([]byte("ab\xcc"), true); got != 1 {
			t.Errorf("%v.NextBoundary(mid-invalid, true) = %d, want 1", f, got)
		}
		if got := f.NextBoundary([]byte("ab\xcc"), false); got != 1 {
			t.Errorf("%v.NextBoundary(mid-invalid, false) = %d, want 1", f, got)
		}
		// Incomplete trailing segment at !atEOF.
		if got := f.NextBoundary([]byte("a\u0301"), false); got != -1 {
			t.Errorf("%v.NextBoundary(a+mark, false) = %d, want -1", f, got)
		}
		if got := f.NextBoundary([]byte("a\u0301"), true); got != 3 {
			t.Errorf("%v.NextBoundary(a+mark, true) = %d, want 3", f, got)
		}
		// String variants agree.
		if got := f.NextBoundaryInString("a\u0301", false); got != -1 {
			t.Errorf("%v.NextBoundaryInString(a+mark, false) = %d, want -1", f, got)
		}
	}
}

func TestLastBoundaryOverflowAndMarks(t *testing.T) {
	marks := strings.Repeat("\u0301", 40)
	for _, f := range forms {
		// Long non-starter sequence: walking back hits the stream-safe
		// overflow guard.
		got := f.LastBoundary([]byte("a" + marks))
		if got < 0 || got > 1+len(marks) {
			t.Errorf("%v.LastBoundary(long marks) = %d out of range", f, got)
		}
		// Marks only: result is a valid index.
		if g := f.LastBoundary([]byte(marks)); g < -1 || g > len(marks) {
			t.Errorf("%v.LastBoundary(marks) = %d out of range", f, g)
		}
		// Ends with an incomplete rune: the boundary is before the
		// truncated tail (after "ab").
		if g := f.LastBoundary([]byte("abc\xcc")); g != 2 {
			t.Errorf("%v.LastBoundary(truncated tail) = %d, want 2", f, g)
		}
	}
}

func TestIsNormalBytesDeepPath(t *testing.T) {
	// Byte-slice inputs exercise the reorderBuffer compare flusher
	// (cmpNormalBytes) rather than the string closure.
	longDecomposed := []byte(strings.Repeat("cafe\u0301 ", 200))
	longPrecomposed := []byte(strings.Repeat("caf\u00e9 ", 200))
	if NFC.IsNormal(longDecomposed) {
		t.Error("long decomposed input is not NFC-normal")
	}
	if !NFD.IsNormal(longDecomposed) {
		t.Error("long decomposed input is NFD-normal (deep verify)")
	}
	if !NFC.IsNormal(longPrecomposed) {
		t.Error("long precomposed input is NFC-normal")
	}
	if !NFD.IsNormalString(strings.Repeat("cafe\u0301 ", 200)) {
		t.Error("long decomposed string is NFD-normal (deep verify)")
	}
	// Reordered marks fail under both composing and decomposing forms.
	reordered := []byte("a\u0301\u0323") // ccc 230 then 220: out of order
	if NFD.IsNormal(reordered) {
		t.Error("reordered marks are not NFD-normal")
	}
	if NFC.IsNormal(reordered) {
		t.Error("reordered marks are not NFC-normal")
	}
}

func TestHangulCompositionPaths(t *testing.T) {
	// LV syllable + trailing jamo composes to LVT.
	if got := NFC.String("\uac00\u11a8"); got != "\uac01" {
		t.Errorf("NFC(LV+T) = %q, want U+AC01", got)
	}
	// L + V composes to LV.
	if got := NFC.String("\u1100\u1161"); got != "\uac00" {
		t.Errorf("NFC(L+V) = %q, want U+AC00", got)
	}
	// Jamo sequences under NFD pass through unchanged.
	if got := NFD.String("\u1100\u1161\u11a8"); got != "\u1100\u1161\u11a8" {
		t.Errorf("NFD(jamo) = %q", got)
	}
	// Compatibility forms also compose Hangul algorithmically.
	if got := NFKC.String("\u1100\u1161"); got != "\uac00" {
		t.Errorf("NFKC(L+V) = %q, want U+AC00", got)
	}
	if got := NFKD.String("\uac01"); got != "\u1100\u1161\u11a8" {
		t.Errorf("NFKD(LVT) = %q", got)
	}
	// Append variants of the same compositions.
	if got := string(NFC.Append(nil, []byte("\uac00\u11a8")...)); got != "\uac01" {
		t.Errorf("NFC.Append(LV+T) = %q", got)
	}
	if got := string(NFKC.AppendString(nil, "\u1100\u1161")); got != "\uac00" {
		t.Errorf("NFKC.AppendString(L+V) = %q", got)
	}
	// Iterating jamo under NFD.
	var it Iter
	it.InitString(NFD, "\u1100\u1161\u11a8")
	var sb strings.Builder
	for !it.Done() {
		sb.Write(it.Next())
	}
	if sb.String() != "\u1100\u1161\u11a8" {
		t.Errorf("iter jamo = %q", sb.String())
	}
}

func TestIllFormedUTF8Handling(t *testing.T) {
	// Invalid UTF-8 must be preserved verbatim by every form.
	cases := [][]byte{
		{0x80},
		{0xf8, 0x80, 0x80, 0x80, 0x80},
		[]byte("a\xf0\x80b"),
		[]byte("\xc0\xaf"),
		[]byte("ok\xed\xa0\x80yz"),
	}
	for _, f := range forms {
		for _, in := range cases {
			got := f.Bytes(in)
			if !bytes.Equal(got, in) {
				t.Errorf("%v.Bytes(%q) = %q, want unchanged", f, in, got)
			}
		}
	}
}

func TestPatchTailIllFormed(t *testing.T) {
	// A destination ending in a valid rune followed by stray
	// continuation bytes, combined with a source starting with
	// combining marks, exercises the patchTail repair path.
	out := []byte("ab\u0301\x80") // NFD-normal prefix + stray continuation
	got := NFD.AppendString(out, "\u0301x")
	if !strings.HasPrefix(string(got), "ab") {
		t.Errorf("patchTail lost prefix: %q", got)
	}
	if !strings.Contains(string(got), "\x80") {
		t.Errorf("patchTail dropped stray continuation byte: %q", got)
	}
	if !strings.HasSuffix(string(got), "x") {
		t.Errorf("patchTail lost appended input: %q", got)
	}

	// Long non-starter tail plus a leading mark in src: the stream-safe
	// overflow guard inserts a grapheme joiner during the merge.
	marks := strings.Repeat("\u0301", 40)
	merged := NFD.AppendString([]byte("a"+marks), "\u0301 end")
	if !strings.Contains(string(merged), "a") || !strings.HasSuffix(string(merged), "end") {
		t.Errorf("patchTail merge = %q", merged)
	}
	if !strings.Contains(string(merged), "\u034f") {
		t.Errorf("expected CGJ in long merge: %q", merged)
	}
}

func TestIllFormedUTF8LookupPaths(t *testing.T) {
	// Truncated and malformed multi-byte sequences walk every illegal
	// branch of the trie lookups (bytes and string variants).
	cases := []string{
		"\xc3",             // truncated 2-byte
		"\xe1\x80",         // truncated 3-byte
		"\xf0\x9f",         // truncated 4-byte
		"\xf0\x9f\x98",     // truncated 4-byte, 3 of 4
		"\xc3\x41",         // bad continuation for 2-byte
		"\xe1\x41\x80",     // bad continuation for 3-byte
		"\xf0\x41\x80\x80", // bad continuation (early) for 4-byte
		"\xf0\x9f\x41\x80", // bad continuation (mid) for 4-byte
		"\xf0\x9f\x98\x41", // bad continuation (late) for 4-byte
	}
	for _, f := range forms {
		for _, in := range cases {
			// String and bytes paths must agree and preserve the bytes.
			if got := f.String(in); got != in {
				t.Errorf("%v.String(%q) = %q, want unchanged", f, in, got)
			}
			if got := string(f.Bytes([]byte(in))); got != in {
				t.Errorf("%v.Bytes(%q) = %q, want unchanged", f, in, got)
			}
			// Properties lookups handle the malformed lead without panic.
			f.Properties([]byte(in))
			f.PropertiesString(in)
			f.Span([]byte(in), true)
			f.SpanString(in, true)
		}
	}
}

func TestPatchTailContinuationSource(t *testing.T) {
	// patchTail triggers when the SOURCE begins with raw continuation
	// bytes (not a valid rune): the tail of the destination is repaired
	// and the continuation bytes are preserved verbatim.
	out := []byte("ab\u0301\x80") // NFD-normal prefix + stray continuation
	got := NFD.AppendString(out, "\x80 tail")
	if !strings.HasPrefix(string(got), "ab") {
		t.Errorf("patchTail lost prefix: %q", got)
	}
	if !strings.Contains(string(got), "\x80") {
		t.Errorf("patchTail dropped stray continuation byte: %q", got)
	}
	if !strings.HasSuffix(string(got), "tail") {
		t.Errorf("patchTail lost appended input: %q", got)
	}

	// Long non-starter tail plus continuation-byte source: all marks
	// and the stray byte must survive the repair.
	marks := strings.Repeat("\u0301", 40)
	merged := NFD.AppendString([]byte("a"+marks), "\x80 end")
	if !strings.HasPrefix(string(merged), "a") || !strings.HasSuffix(string(merged), "end") {
		t.Errorf("patchTail merge = %q", merged)
	}
	if !strings.Contains(string(merged), "\x80") {
		t.Errorf("stray continuation lost in long merge: %q", merged)
	}
	if strings.Count(string(merged), "\u0301") < 40 {
		t.Errorf("marks lost in long merge: %q", merged)
	}
}

func TestHangulCompositionEdgeBranches(t *testing.T) {
	// Blocked-mark branch: a lower-CCC mark after a higher-CCC mark.
	got := NFC.String("\uac00\u0301\u0316")
	if !strings.HasPrefix(got, "\uac00") {
		t.Errorf("NFC(Hangul + blocked marks) = %q", got)
	}
	// Hangul followed by a composing mark (falls back to the
	// composition table inside combineHangul).
	got = NFC.String("\uac00\u0301")
	if !strings.HasPrefix(got, "\uac00") {
		t.Errorf("NFC(Hangul + mark) = %q", got)
	}
	// Two syllables and a jamo mix under every form.
	in := "\uac00\u1100\u1161\uac01\u11a8"
	for _, f := range forms {
		if f.String(f.String(in)) != f.String(in) {
			t.Errorf("%v not idempotent on Hangul mix %q", f, in)
		}
	}
}
