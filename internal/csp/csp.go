package csp

import (
	"strings"
)

type Finding struct {
	ID        string
	Severity  string // HIGH/MEDIUM/LOW/INFO
	Title     string
	Detail    string
	Evidence  string
	Remedy    string
	Directive string
}

type Result struct {
	Policy   string
	Findings []Finding
}

func Evaluate(cspHeader string) Result {
	res := Result{Policy: cspHeader}
	if strings.TrimSpace(cspHeader) == "" {
		res.Findings = append(res.Findings, Finding{
			ID: "csp.missing", Severity: "MEDIUM", Title: "CSP header missing",
			Detail: "No Content-Security-Policy header present; increases XSS/injection risk.",
			Remedy: "Add a restrictive CSP with nonces/hashes and narrowed sources.",
		})
		return res
	}

	// normalize & split to directives
	parts := splitDirectives(cspHeader)
	dir := map[string][]string{}
	for _, p := range parts {
		k, vals := splitKV(p)
		if k == "" { continue }
		dir[k] = vals
	}

	// Required/Recommended directives presence
	if _, ok := dir["default-src"]; !ok {
		res.Findings = append(res.Findings, Finding{
			ID: "csp.defaultsrc.missing", Severity: "LOW",
			Title: "default-src directive missing",
			Detail: "Without default-src, other directives may fall back to overly permissive defaults.",
			Remedy: "Add default-src 'none' (or minimal set) and override per-need.",
			Directive: "default-src",
		})
	}
	if _, ok := dir["frame-ancestors"]; !ok {
		res.Findings = append(res.Findings, Finding{
			ID: "csp.frameancestors.missing", Severity: "MEDIUM",
			Title: "Clickjacking protection missing in CSP",
			Detail: "No frame-ancestors; page may be embedded by attackers.",
			Remedy: "Add frame-ancestors 'none' (or your origin).",
			Directive: "frame-ancestors",
		})
	}
	if _, ok := dir["object-src"]; !ok {
		res.Findings = append(res.Findings, Finding{
			ID: "csp.objectsrc.missing", Severity: "LOW",
			Title: "object-src missing",
			Detail: "object/embed can load unsafe active content.",
			Remedy: "Add object-src 'none'.",
			Directive: "object-src",
		})
	}

	// Weak patterns per directive
	weakTokens := []string{"'unsafe-inline'", "'unsafe-eval'"}
	for k, vals := range dir {
		valstr := strings.Join(vals, " ")
		lval := strings.ToLower(valstr)

		for _, w := range weakTokens {
			if strings.Contains(lval, w) {
				res.Findings = append(res.Findings, Finding{
					ID: "csp.weak." + strings.ReplaceAll(w, "'", ""),
					Severity: "MEDIUM",
					Title: "CSP contains " + w,
					Detail: "Inline scripts/styles or eval weaken XSS protection.",
					Evidence: k + " " + valstr,
					Remedy: "Use nonces/hashes for scripts/styles; remove eval.",
					Directive: k,
				})
			}
		}
		// overly broad sources
		if strings.Contains(lval, "*") || strings.Contains(lval, "data:") || strings.Contains(lval, "blob:") {
			res.Findings = append(res.Findings, Finding{
				ID: "csp.wildcard",
				Severity: "MEDIUM",
				Title: "Overly broad CSP sources",
				Detail: "Wildcards, data:, blob: can widen attack surface.",
				Evidence: k + " " + valstr,
				Remedy: "Pin exact hosts; avoid data:/blob: unless strictly required.",
				Directive: k,
			})
		}
	}

	// Mixed content hardening
	if _, ok := dir["upgrade-insecure-requests"]; !ok {
		res.Findings = append(res.Findings, Finding{
			ID: "csp.upgradeinsecure.missing", Severity: "LOW",
			Title: "upgrade-insecure-requests missing",
			Detail: "Mixed content might be allowed if site ever serves http links.",
			Remedy: "Add upgrade-insecure-requests (and ensure HSTS).",
			Directive: "upgrade-insecure-requests",
		})
	}

	return res
}

func splitDirectives(csp string) []string {
	semi := strings.Split(csp, ";")
	out := make([]string, 0, len(semi))
	for _, s := range semi {
		s = strings.TrimSpace(s)
		if s != "" { out = append(out, s) }
	}
	return out
}

func splitKV(d string) (string, []string) {
	fields := strings.Fields(d)
	if len(fields) == 0 { return "", nil }
	k := strings.ToLower(fields[0])
	return k, fields[1:]
}
