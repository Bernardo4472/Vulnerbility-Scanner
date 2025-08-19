package csp

import "testing"

func TestEvaluate(t *testing.T) {
	tests := []struct{
		name string
		p    string
		wantContains []string // IDs expected
		notContains []string
	}{
		{"missing", "", []string{"csp.missing"}, nil},
		{"weak_inline", "default-src *; script-src 'unsafe-inline'", []string{"csp.weak.unsafe-inline","csp.wildcard"}, nil},
		{"good_minimal", "default-src 'none'; frame-ancestors 'none'; object-src 'none'", nil, []string{"csp.missing","csp.weak.unsafe-inline","csp.wildcard"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Evaluate(tt.p)
			got := map[string]bool{}
			for _, f := range res.Findings { got[f.ID] = true }

			for _, id := range tt.wantContains {
				if !got[id] { t.Fatalf("expected finding %q", id) }
			}
			for _, id := range tt.notContains {
				if got[id] { t.Fatalf("unexpected finding %q", id) }
			}
		})
	}
}
