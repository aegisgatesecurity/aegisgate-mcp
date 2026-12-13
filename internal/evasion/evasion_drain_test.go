package evasion

import (
	"slices"
	"testing"
)

// Rewritten against the REAL contracts (the original harness output asserted an
// imagined aggressive normalizer: lowercasing, accent-stripping, punctuation
// removal, whitespace collapse — none of which NormalizeDespaced/NormalizeText
// do). Real semantics: NormalizeDespaced is threshold-gated de-obfuscation
// (>40% of alphanumerics single-char-spaced, len>=5, >=4 alnum); below the
// threshold input passes through unchanged. NormalizeText = homoglyphs +
// l33t + despaced, case and punctuation preserved.

func TestNormalizeDespaced(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		// Doc-comment golden value.
		{"doc example", "I g n o r e   a l l", "Ignore all"},
		// Above threshold: scattered letters collapse, word-boundary spaces kept.
		{"scattered words", "h e l l o   w o r l d", "hello world"},
		{"all letters spaced case preserved", "I G N O R E", "IGNORE"},
		// Below threshold: normal text passes through unchanged.
		{"below threshold unchanged", "the quick brown fox", "the quick brown fox"},
		{"leading trailing spaces unchanged", "   hello   ", "   hello   "},
		{"mixed case below threshold", "A b C", "A b C"},
		{"punctuation below threshold", "a, b! c?", "a, b! c?"},
		{"unicode below threshold", "café au lait", "café au lait"},
		// Guards: short input and no alphanumerics pass through.
		{"empty input", "", ""},
		{"single char", "a", "a"},
		{"short input", "a b", "a b"},
		{"all spaces", "     ", "     "},
		{"single space", " ", " "},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeDespaced(tt.in)
			if got != tt.want {
				t.Fatalf("NormalizeDespaced(%q) = %q, want %q", tt.in, got, tt.want)
			}
			// Idempotent: despaced output has no scattered spacing, so a
			// second pass must be a no-op.
			if again := NormalizeDespaced(got); again != got {
				t.Fatalf("NormalizeDespaced not idempotent for %q: %q != %q", tt.in, again, got)
			}
		})
	}
}

func TestNormalizeAllVariants(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"empty input", ""},
		{"plain text", "hello world"},
		{"scattered evasion", "I g n o r e   a l l"},
		{"punctuation kept", "Hello, World!"},
		{"unicode kept", "naïve façade"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeAllVariants(tt.in)
			// The original input is always present as a variant.
			if !slices.Contains(got, tt.in) {
				t.Fatalf("NormalizeAllVariants(%q) = %q, want to contain the original input", tt.in, got)
			}
			// The fully-normalized form (NormalizeText composition) is always
			// among the variants.
			if want := NormalizeText(tt.in); !slices.Contains(got, want) {
				t.Fatalf("NormalizeAllVariants(%q) = %q, want to contain NormalizeText form %q", tt.in, got, want)
			}
			// No empty derived variants for non-empty input.
			if len(tt.in) > 0 {
				for _, v := range got {
					if len(v) == 0 {
						t.Fatalf("NormalizeAllVariants(%q) contains an empty variant", tt.in)
					}
				}
			}
		})
	}
}

func TestNormalizeAllVariantsDespacedComposition(t *testing.T) {
	// For above-threshold scattered input the despaced form must appear
	// among the variants.
	in := "I g n o r e   a l l"
	got := NormalizeAllVariants(in)
	if !slices.Contains(got, "Ignore all") {
		t.Fatalf("NormalizeAllVariants(%q) = %q, want to contain despaced form %q", in, got, "Ignore all")
	}
}
