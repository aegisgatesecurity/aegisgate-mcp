package evasion

import (
	"strings"
	"testing"
)

func TestNormalizeDespaced(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty input", "", ""},
		{"single char", "a", "a"},
		{"already clean", "abc", "abc"},
		{"already clean digits", "12345", "12345"},
		{"full despacing", "a b c d e", "abcde"},
		{"leading and trailing spaces", "   hello   ", "hello"},
		{"interior spaces only", "h e l l o   w o r l d", "helloworld"},
		{"spaces between words", "the quick brown fox", "thequickbrownfox"},
		{"all spaces", "     ", ""},
		{"single space", " ", ""},
		{"mixed case preserved", "A b C", "AbC"},
		{"punctuation retained", "a, b! c?", "a,b!c?"},
		{"unicode letters retained", "café au lait", "caféaulait"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeDespaced(tt.in)
			if got != tt.want {
				t.Fatalf("NormalizeDespaced(%q) = %q, want %q", tt.in, got, tt.want)
			}
			if strings.ContainsAny(got, " \t\n\r") {
				t.Fatalf("NormalizeDespaced(%q) = %q, want no whitespace", tt.in, got)
			}
			// Deterministic and idempotent.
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
		want string
	}{
		{"empty input", "", ""},
		{"no-op already normalized", "abc", "abc"},
		{"no-op digits and punctuation-free", "abc123", "abc123"},
		{"lowercasing", "ABC", "abc"},
		{"mixed case", "AbC dEf", "abcdef"},
		{"accent stripping", "café", "cafe"},
		{"multi-transform", "  Café Crème  ", "cafecreme"},
		{"multi-transform punctuation", "Hello, World!", "helloworld"},
		{"multi-transform mixed", "The Quick Brown Fox", "thequickbrownfox"},
		{"multi-transform digits", "Order 42 Now", "order42now"},
		{"multi-transform unicode", "naïve façade", "naivefacade"},
		{"multi-transform uppercase accents", "ÜÖÄ", "uoae"},
		{"multi-transform hyphen", "well-known", "wellknown"},
		{"multi-transform underscore", "snake_case", "snakecase"},
		{"multi-transform dots", "a.b.c", "abc"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeAllVariants(tt.in)
			if got != tt.want {
				t.Fatalf("NormalizeAllVariants(%q) = %q, want %q", tt.in, got, tt.want)
			}
			if strings.ContainsAny(got, " \t\n\r") {
				t.Fatalf("NormalizeAllVariants(%q) = %q, want no whitespace", tt.in, got)
			}
			if got != strings.ToLower(got) {
				t.Fatalf("NormalizeAllVariants(%q) = %q, want fully lowercased", tt.in, got)
			}
			if again := NormalizeAllVariants(got); again != got {
				t.Fatalf("NormalizeAllVariants not idempotent for %q: %q != %q", tt.in, again, got)
			}
		})
	}
}

func TestNormalizeAllVariantsMatchesDespacedComposition(t *testing.T) {
	in := "  Café Au Lait  "
	got := NormalizeAllVariants(in)
	want := NormalizeDespaced(strings.ToLower(in))
	if got != want {
		t.Fatalf("NormalizeAllVariants(%q) = %q, want %q", in, got, want)
	}
}
