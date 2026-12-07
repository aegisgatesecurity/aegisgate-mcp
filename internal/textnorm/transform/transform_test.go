// SPDX-License-Identifier: Apache-2.0
// Tests for internal/textnorm/transform (vendored x/text transform).
// Exercises Reader, Writer, Chain, RemoveFunc, String, Bytes, and Append
// with real transformers and error propagation.

package transform

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

// errProcessor errors out on a specific input byte.
type errProcessor struct{ NopResetter }

var errProcessing = errors.New("transform: processing error")

func (errProcessor) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	n := copy(dst, src)
	if n < len(src) {
		err = ErrShortDst
	}
	for _, b := range src {
		if b == '@' {
			err = errProcessing
			break
		}
	}
	return n, n, err
}

// lowerCaseASCII lowercases ASCII letters.
type lowerCaseASCII struct{ NopResetter }

func (lowerCaseASCII) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	n := copy(dst, src)
	for i := 0; i < n; i++ {
		if 'A' <= dst[i] && dst[i] <= 'Z' {
			dst[i] += 'a' - 'A'
		}
	}
	if n < len(src) {
		err = ErrShortDst
	}
	return n, n, err
}

// doubler doubles every input byte (a 1:2 expanding transformer).
type doubler struct{ NopResetter }

func (doubler) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	for len(src) > 0 {
		if len(dst) < 2 {
			err = ErrShortDst
			break
		}
		dst[0] = src[0]
		dst[1] = src[0]
		dst = dst[2:]
		src = src[1:]
		nDst += 2
		nSrc++
	}
	return nDst, nSrc, err
}

// delayed consumes bytes but only produces output once it has at least
// 4 input bytes (or atEOF), forcing ErrShortSrc handling upstream.
type delayed struct{ NopResetter }

func (delayed) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	if len(src) < 4 && !atEOF {
		return 0, 0, ErrShortSrc
	}
	n := len(src) / 4 * 4
	if atEOF {
		n = len(src)
	}
	m := copy(dst, src[:n])
	if m < n {
		return m, 0, ErrShortDst
	}
	return m, n, nil
}

// inconsistent returns success without consuming its input.
type inconsistent struct{ NopResetter }

func (inconsistent) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	n := copy(dst, src)
	return n, 0, nil
}

// flaky returns ErrShortSrc on the first call and succeeds afterwards.
type flaky struct {
	NopResetter
	called bool
}

func (f *flaky) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	if !f.called {
		f.called = true
		return 0, 0, ErrShortSrc
	}
	n := copy(dst, src)
	if n < len(src) {
		return n, n, ErrShortDst
	}
	return n, n, nil
}

func TestNop(t *testing.T) {
	// Nop copies input to output and spans everything.
	nDst, nSrc, err := Nop.Transform(make([]byte, 10), []byte("hello"), true)
	if nDst != 5 || nSrc != 5 || err != nil {
		t.Errorf("Nop.Transform = %d, %d, %v", nDst, nSrc, err)
	}
	nDst, nSrc, err = Nop.Transform(make([]byte, 3), []byte("hello"), true)
	if nDst != 3 || nSrc != 3 || err != ErrShortDst {
		t.Errorf("Nop short dst = %d, %d, %v", nDst, nSrc, err)
	}
	n, err := Nop.Span([]byte("hello"), true)
	if n != 5 || err != nil {
		t.Errorf("Nop.Span = %d, %v", n, err)
	}
}

func TestDiscard(t *testing.T) {
	nDst, nSrc, err := Discard.Transform(nil, []byte("hello"), true)
	if nDst != 0 || nSrc != 5 || err != nil {
		t.Errorf("Discard.Transform = %d, %d, %v", nDst, nSrc, err)
	}
}

func TestReaderHappyPath(t *testing.T) {
	r := NewReader(bytes.NewReader([]byte("Hello, WORLD!")), lowerCaseASCII{})
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "hello, world!" {
		t.Errorf("got %q, want %q", got, "hello, world!")
	}
}

func TestReaderPropagatesError(t *testing.T) {
	r := NewReader(bytes.NewReader([]byte("ok@bad")), errProcessor{})
	buf := make([]byte, 64)
	var got []byte
	for {
		n, err := r.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			if !errors.Is(err, errProcessing) {
				t.Errorf("unexpected error: %v", err)
			}
			break
		}
	}
	if !bytes.HasPrefix(got, []byte("ok")) {
		t.Errorf("expected processed prefix, got %q", got)
	}
	// Subsequent reads keep returning the error.
	if _, err := r.Read(buf); !errors.Is(err, errProcessing) {
		t.Errorf("error not sticky: %v", err)
	}
}

func TestReaderInconsistentByteCount(t *testing.T) {
	r := NewReader(bytes.NewReader([]byte("abcdef")), inconsistent{})
	buf := make([]byte, 64)
	if _, err := r.Read(buf); !errors.Is(err, errInconsistentByteCount) {
		t.Errorf("expected errInconsistentByteCount, got %v", err)
	}
}

func TestReaderShortSrcGrows(t *testing.T) {
	// delayed forces ErrShortSrc on small reads; the reader must
	// accumulate source bytes until the transformer can proceed.
	r := NewReader(io.MultiReader(
		bytes.NewReader([]byte("ab")),
		bytes.NewReader([]byte("cd")),
		bytes.NewReader([]byte("ef")),
	), delayed{})
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "abcdef" {
		t.Errorf("got %q", got)
	}
}

func TestWriterHappyPathAndClose(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, lowerCaseASCII{})
	if n, err := w.Write([]byte("Hello, ")); err != nil || n != 7 {
		t.Errorf("Write = %d, %v", n, err)
	}
	if n, err := w.Write([]byte("WORLD!")); err != nil || n != 6 {
		t.Errorf("Write = %d, %v", n, err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if buf.String() != "hello, world!" {
		t.Errorf("got %q", buf.String())
	}
}

func TestWriterUnderlyingError(t *testing.T) {
	w := NewWriter(errWriter{}, Nop)
	_, err := w.Write([]byte("data"))
	if err != errFailWrite {
		t.Errorf("expected underlying writer error, got %v", err)
	}
}

type errWriter struct{}

var errFailWrite = errors.New("fail write")

func (errWriter) Write(p []byte) (int, error) { return 0, errFailWrite }

func TestWriterCloseUnderlyingError(t *testing.T) {
	w := NewWriter(errWriter{}, Nop)
	if err := w.Close(); err != errFailWrite {
		t.Errorf("Close = %v, want %v", err, errFailWrite)
	}
}

func TestWriterFlakyShortSrc(t *testing.T) {
	// flaky returns ErrShortSrc once: the writer must buffer and retry.
	var buf bytes.Buffer
	f := &flaky{}
	w := NewWriter(&buf, f)
	if _, err := w.Write([]byte("xyz")); err != nil {
		t.Errorf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if buf.String() != "xyz" {
		t.Errorf("got %q", buf.String())
	}
}

func TestRemoveFunc(t *testing.T) {
	rm := RemoveFunc(func(r rune) bool { return r == 'x' })

	out, n, err := String(rm, "hxexllox")
	if err != nil || n != 8 || out != "hello" {
		t.Errorf("String(remove x) = %q, %d, %v", out, n, err)
	}

	// Invalid UTF-8 at EOF is replaced by U+FFFD (kept: 'x' filter is false).
	in := []byte{'a', 0x80, 'b'}
	outB, n, err := Bytes(rm, in)
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	if n != 3 || !utf8.Valid(outB) {
		t.Errorf("Bytes(invalid utf8) = %q, %d", outB, n)
	}
	if outB[0] != 'a' || outB[len(outB)-1] != 'b' {
		t.Errorf("unexpected output %q", outB)
	}

	// Truncated rune without atEOF → ErrShortSrc.
	dst := make([]byte, 16)
	_, _, err = rm.Transform(dst, []byte{'a', 0xF0}, false)
	if err != ErrShortSrc {
		t.Errorf("truncated rune: err = %v, want ErrShortSrc", err)
	}

	// Very short dst → ErrShortDst (invalid rune replacement needs 3 bytes).
	_, _, err = rm.Transform(make([]byte, 1), []byte{0x80}, true)
	if err != ErrShortDst {
		t.Errorf("short dst: err = %v, want ErrShortDst", err)
	}

	// Multi-byte rune removal.
	out, _, err = String(rm, "αxβ")
	if err != nil {
		t.Fatalf("String multi-byte: %v", err)
	}
	if out != "αβ" {
		t.Errorf("got %q, want %q", out, "αβ")
	}

	// Removal of a valid rune with too-small dst.
	_, _, err = rm.Transform(make([]byte, 1), []byte("αβ"), true)
	if err != ErrShortDst {
		t.Errorf("rune short dst: err = %v, want ErrShortDst", err)
	}
}

func TestChain(t *testing.T) {
	// Chain of two transformers applied in sequence.
	c := Chain(lowerCaseASCII{}, RemoveFunc(func(r rune) bool { return r == ' ' }))
	out, n, err := String(c, "HELLO WORLD x")
	if err != nil || n != 13 {
		t.Errorf("String(chain) n=%d err=%v", n, err)
	}
	if out != "helloworldx" {
		t.Errorf("got %q, want %q", out, "helloworldx")
	}

	// Chain with zero transformers is a nop.
	out, n, err = String(Chain(), "same")
	if err != nil || n != 4 || out != "same" {
		t.Errorf("Chain() nop = %q, %d, %v", out, n, err)
	}

	// Reset resets all links and is reusable.
	c.Reset()
	out, _, err = String(c, "A B")
	if err != nil || out != "ab" {
		t.Errorf("after Reset: %q, %v", out, err)
	}

	// Chain error propagation: an erroring transformer poisons the chain
	// and the error is returned (and cleared so it is not repeated).
	ec := Chain(lowerCaseASCII{}, errProcessor{})
	out, _, err = String(ec, "ab@cd")
	if err == nil {
		t.Errorf("expected error from chain, got %q", out)
	}
}

func TestChainShortDst(t *testing.T) {
	// Small destination forces ErrShortDst through the chain; a chain
	// with an expanding transformer must still complete via Bytes.
	c := Chain(lowerCaseASCII{}, doubler{})
	out, _, err := Bytes(c, []byte("Go"))
	if err != nil {
		t.Fatalf("Bytes(chain): %v", err)
	}
	if string(out) != "ggoo" {
		t.Errorf("got %q, want %q", out, "ggoo")
	}
}

func TestStringGrowPaths(t *testing.T) {
	// Input larger than the initial buffer with an expanding transformer
	// exercises dst growth.
	in := bytes.Repeat([]byte("ab"), 200) // 400 bytes > initial 128
	out, n, err := String(doubler{}, string(in))
	if err != nil {
		t.Fatalf("String(doubler): %v", err)
	}
	if n != len(in) || len(out) != 2*len(in) {
		t.Errorf("n=%d len(out)=%d, want %d/%d", n, len(out), len(in), 2*len(in))
	}
	if out[:8] != "aabbaabb" {
		t.Errorf("unexpected prefix %q", out[:8])
	}

	// delayed forces src growth (ErrShortSrc with no progress).
	out, n, err = String(delayed{}, "abcdefg")
	if err != nil {
		t.Fatalf("String(delayed): %v", err)
	}
	if out != "abcdefg" || n != 7 {
		t.Errorf("got %q, %d", out, n)
	}

	// Empty input fast path.
	out, n, err = String(Nop, "")
	if err != nil || n != 0 || out != "" {
		t.Errorf("String(Nop, empty) = %q, %d, %v", out, n, err)
	}

	// No-op passthrough returns the prefix without allocation.
	out, n, err = String(Nop, "unchanged")
	if err != nil || n != 9 || out != "unchanged" {
		t.Errorf("String(Nop) = %q, %d, %v", out, n, err)
	}
}

func TestBytesAndAppend(t *testing.T) {
	out, n, err := Bytes(lowerCaseASCII{}, []byte("ABC"))
	if err != nil || n != 3 || string(out) != "abc" {
		t.Errorf("Bytes = %q, %d, %v", out, n, err)
	}

	// Append grows dst when capacity is exhausted.
	dst := make([]byte, 0, 1)
	out, n, err = Append(lowerCaseASCII{}, dst, []byte("ABC"))
	if err != nil || n != 3 || string(out) != "abc" {
		t.Errorf("Append = %q, %d, %v", out, n, err)
	}

	// Append into existing content.
	base := []byte("pre-")
	out, n, err = Append(lowerCaseASCII{}, base, []byte("XYZ"))
	if err != nil || n != 3 || string(out) != "pre-xyz" {
		t.Errorf("Append base = %q, %d, %v", out, n, err)
	}

	// Expansion via doAppend growth loop.
	out, n, err = Append(doubler{}, make([]byte, 0, 2), []byte("abcd"))
	if err != nil || n != 4 || string(out) != "aabbccdd" {
		t.Errorf("Append doubler = %q, %d, %v", out, n, err)
	}
}

func TestRemoveFuncSpanlessReset(t *testing.T) {
	// RemoveFunc implements Reset via its method set.
	var tr Transformer = RemoveFunc(func(r rune) bool { return r >= '0' && r <= '9' })
	tr.Reset()
	out, _, err := String(tr, "a1b2")
	if err != nil {
		t.Fatalf("String: %v", err)
	}
	if out != "ab" {
		t.Errorf("got %q, want %q", out, "ab")
	}
}

// slowIdentity copies at most 100 bytes per call (identity), reporting
// ErrShortDst when more input remains.
type slowIdentity struct{ NopResetter }

func (slowIdentity) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	n := len(src)
	if len(dst) < n {
		n = len(dst)
	}
	if n > 100 {
		n = 100
	}
	copy(dst, src[:n])
	if n < len(src) {
		err = ErrShortDst
	}
	return n, n, err
}

// firstShortSrc returns ErrShortSrc with no progress on its first call.
type firstShortSrc struct {
	NopResetter
	called bool
}

func (t *firstShortSrc) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	if !t.called && !atEOF {
		t.called = true
		return 0, 0, ErrShortSrc
	}
	n := copy(dst, src)
	if n < len(src) {
		return n, n, ErrShortDst
	}
	return n, n, nil
}

// firstIdentityDoubler emits input bytes unchanged until 128 bytes have
// been seen, then doubles every byte.
type firstIdentityDoubler struct {
	NopResetter
	n int
}

func (t *firstIdentityDoubler) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	for len(src) > 0 {
		if t.n < 128 {
			if len(dst) == 0 {
				err = ErrShortDst
				break
			}
			dst[0] = src[0]
			dst, src = dst[1:], src[1:]
			nDst++
			nSrc++
			t.n++
			continue
		}
		if len(dst) < 2 {
			err = ErrShortDst
			break
		}
		dst[0], dst[1] = src[0], src[0]
		dst, src = dst[2:], src[1:]
		nDst += 2
		nSrc++
		t.n++
	}
	return nDst, nSrc, err
}

// strict4 requires input length to be a multiple of 4.
type strict4 struct{ NopResetter }

func (strict4) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	if len(src)%4 != 0 {
		return 0, 0, ErrShortSrc
	}
	n := copy(dst, src)
	if n < len(src) {
		return n, n, ErrShortDst
	}
	return n, n, nil
}

func TestReaderShortDstMakeRoom(t *testing.T) {
	// doubler expands 5000 bytes to 10000: the reader's 4096-byte dst
	// cannot hold a full src chunk, so the make-room path runs.
	in := bytes.Repeat([]byte("a"), 5000)
	r := NewReader(bytes.NewReader(in), doubler{})
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != 10000 || bytes.Contains(got, []byte("aa")) == false {
		t.Errorf("len=%d", len(got))
	}
	for i, b := range got {
		if b != 'a' {
			t.Fatalf("byte %d = %q", i, b)
		}
	}
}

func TestWriterDelayedTwoWrites(t *testing.T) {
	// Two writes with a transformer that needs >= 4 bytes: the first
	// write is buffered (ErrShortSrc), the second continues from the
	// buffered bytes.
	var buf bytes.Buffer
	w := NewWriter(&buf, delayed{})
	if n, err := w.Write([]byte("ab")); err != nil || n != 2 {
		t.Errorf("Write1 = %d, %v", n, err)
	}
	if n, err := w.Write([]byte("cdefghij")); err != nil || n != 8 {
		t.Errorf("Write2 = %d, %v", n, err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if buf.String() != "abcdefghij" {
		t.Errorf("got %q, want %q", buf.String(), "abcdefghij")
	}
}

// partialConsumer buffers small inputs (ErrShortSrc) and, once it has
// at least 10 bytes, consumes all but the last 3, reporting success.
type partialConsumer struct{ NopResetter }

func (partialConsumer) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	if !atEOF && len(src) < 10 {
		return 0, 0, ErrShortSrc
	}
	n := len(src) - 3
	if n < 0 {
		n = 0
	}
	m := copy(dst, src[:n])
	if m < n {
		return m, 0, ErrShortDst
	}
	return m, n, nil
}

func TestWriterInconsistentByteCount(t *testing.T) {
	// partialConsumer consumes 7 of 10 buffered bytes and reports
	// success: the writer detects the unconsumed remainder.
	var buf bytes.Buffer
	w := NewWriter(&buf, partialConsumer{})
	if _, err := w.Write([]byte("abcdefgh")); err != nil {
		t.Errorf("Write1: %v", err)
	}
	if _, err := w.Write([]byte("xy")); err != errInconsistentByteCount {
		t.Errorf("Write2 err = %v, want errInconsistentByteCount", err)
	}
	if buf.String() != "abcdefg" {
		t.Errorf("buffer = %q, want %q", buf.String(), "abcdefg")
	}
}

func TestChainDirectTransformBranches(t *testing.T) {
	dst := make([]byte, 32)

	// ErrShortSrc from the first (only) link propagates.
	c := Chain(delayed{})
	_, _, err := c.Transform(dst, []byte("ab"), false)
	if err != ErrShortSrc {
		t.Errorf("chain ErrShortSrc: got %v", err)
	}

	// Non-short errors become fatal and are returned (and cleared).
	ec := Chain(errProcessor{})
	_, _, err = ec.Transform(dst, []byte("a@b"), true)
	if err != errProcessing {
		t.Errorf("chain fatal: got %v", err)
	}
	// The chain is usable again after the error was surfaced.
	ec.Reset()
	if _, _, err := ec.Transform(dst, []byte("ok"), true); err != nil {
		t.Errorf("after reset: %v", err)
	}

	// ErrShortDst with an empty destination at the last link.
	dc := Chain(lowerCaseASCII{}, doubler{})
	_, _, err = dc.Transform(nil, []byte("a"), true)
	if err != ErrShortDst {
		t.Errorf("chain short dst: got %v", err)
	}

	// A full pipeline through both links with a small dst buffer:
	// ErrShortDst means the chain has buffered input internally; the
	// caller keeps calling Transform (with the remaining src, possibly
	// empty) until the chain drains and returns nil.
	pc := Chain(lowerCaseASCII{}, doubler{})
	var out []byte
	src := []byte("abcd")
	for {
		chunk := make([]byte, 3)
		nDst, nSrc, terr := pc.Transform(chunk, src, true)
		out = append(out, chunk[:nDst]...)
		if nSrc > len(src) {
			nSrc = len(src)
		}
		src = src[nSrc:]
		if terr == nil {
			break
		}
	}
	if len(out) != 8 || string(out[:2]) != "aa" || string(out[6:]) != "dd" {
		t.Errorf("pipeline output = %q", out)
	}
}

func TestStringShortDstPrefixBreak(t *testing.T) {
	// slowIdentity copies 100 identical bytes and reports ErrShortDst:
	// String detects the equal prefix, breaks, and resumes.
	in := strings.Repeat("x", 130)
	out, n, err := String(slowIdentity{}, in)
	if err != nil {
		t.Fatalf("String: %v", err)
	}
	if n != len(in) || out != in {
		t.Errorf("n=%d out=%q", n, out)
	}
}

func TestStringShortSrcNoProgress(t *testing.T) {
	// First call makes no progress with ErrShortSrc: String breaks out
	// of the prefix loop, then completes on the retry (src growth).
	in := strings.Repeat("y", 130)
	out, n, err := String(&firstShortSrc{}, in)
	if err != nil {
		t.Fatalf("String: %v", err)
	}
	if n != len(in) || out != in {
		t.Errorf("n=%d len(out)=%d", n, len(out))
	}
}

func TestStringPrefixGrowth(t *testing.T) {
	// Identity prefix followed by doubling: dst must grow past the
	// initial 128-byte buffer while the first 128 bytes are a prefix.
	in := strings.Repeat("z", 200)
	out, n, err := String(&firstIdentityDoubler{}, in)
	if err != nil {
		t.Fatalf("String: %v", err)
	}
	if n != len(in) {
		t.Errorf("n=%d, want %d", n, len(in))
	}
	if len(out) != 128+2*(len(in)-128) {
		t.Errorf("len(out)=%d, want %d", len(out), 128+2*(len(in)-128))
	}
	if out[:128] != in[:128] {
		t.Error("identity prefix mangled")
	}
	for i := 128; i < len(out); i += 2 {
		if out[i] != 'z' || out[i+1] != 'z' {
			t.Error("doubled section mangled")
			break
		}
	}
}

func TestStringErrShortSrcAtEOF(t *testing.T) {
	// strict4 rejects non-multiple-of-4 input even at EOF.
	_, n, err := String(strict4{}, "abcde")
	if err != ErrShortSrc {
		t.Errorf("err = %v, want ErrShortSrc", err)
	}
	if n != 0 {
		t.Errorf("n = %d, want 0", n)
	}
	// Multiple of four succeeds.
	out, n, err := String(strict4{}, "abcdefgh")
	if err != nil || n != 8 || out != "abcdefgh" {
		t.Errorf("got %q, %d, %v", out, n, err)
	}
}

func TestNopResetterReset(t *testing.T) {
	// Embedding NopResetter yields a Reset method.
	var t1 Transformer = lowerCaseASCII{}
	t1.Reset()
	var t2 Transformer = errProcessor{}
	t2.Reset()
}
