package scanner

import "testing"

func TestLooksBinary(t *testing.T) {
	tests := []struct {
		name   string
		sample []byte
		want   bool
	}{
		{"nil", nil, false},
		{"empty", []byte{}, false},
		{"ascii text", []byte("hello world\n"), false},
		{"utf-8 text", []byte("merhaba dünya, şifre: ğüşiöç"), false},
		{"nul in the middle", []byte("ab\x00cd"), true},
		{"nul at the start", []byte{0, 1, 2}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := LooksBinary(tc.sample); got != tc.want {
				t.Errorf("LooksBinary(%q) = %v, want %v", tc.sample, got, tc.want)
			}
		})
	}
}
