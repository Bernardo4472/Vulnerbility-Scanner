# RokasSecScanner 🛡️  
*Simple, fast, and extensible web security scanner for developers & hackers.*

RokasSecScanner is a lightweight Go-based tool that helps you **spot common web security issues in seconds**.  
It checks **headers, cookies, CSP, CSRF tokens, and TLS configs**, and can even **crawl multiple pages** to expand coverage.  
Designed for **developers, security enthusiasts, and DevSecOps teams** who want quick insights without heavy scanners.

---

## Features in Short 🚀
- ✅ Security headers (CSP, HSTS, Referrer-Policy, XFO, etc.)  
- ✅ Cookie analysis (Secure, HttpOnly, SameSite, `__Host-` rules)  
- ✅ CSP evaluator (weak directives, wildcards, missing directives)  
- ✅ CSRF token detection in forms  
- ✅ TLS certificate validation  
- ✅ JSON output with severity & remediation advice  

---

## Features 🚀

### 1. HTTP Security Headers
Checks for the presence and quality of key security headers:
- `Content-Security-Policy` (CSP) → missing policy, unsafe directives (`unsafe-inline`, `unsafe-eval`), overly broad sources (`*`, `blob:`, `data:`).
- `Strict-Transport-Security` (HSTS) → verifies `max-age ≥ 15552000`, `includeSubDomains`, `preload`.
- `X-Frame-Options` or CSP `frame-ancestors` → clickjacking protection.
- `X-Content-Type-Options`, `X-XSS-Protection`, `Referrer-Policy`, `Permissions-Policy`.
- Detects **information leakage** via `Server`, `X-Powered-By`, etc.

### 2. Cookie Analysis
Inspects cookies, especially session/authentication cookies:
- Must include `Secure`, `HttpOnly`, `SameSite`.
- Validates `__Host-` prefix rules (`Secure`, `Path=/`, no `Domain`).

### 3. CSP Evaluator 🔍
A dedicated module to analyze CSP quality:
- Missing directives: `default-src`, `frame-ancestors`, `object-src`.
- Weak directives: `unsafe-inline`, `unsafe-eval`.
- Overly broad sources: wildcards `*`, `data:`, `blob:`.
- Missing `upgrade-insecure-requests`.
- Returns clear **remediation advice**.

### 4. CSRF Protection Checks
- Inspects all HTML forms.
- Flags state-changing forms (`POST`, `PUT`, `PATCH`, `DELETE`) without CSRF tokens.
- Supports token detection in `input` fields and `meta` tags.
- Notes whether the form action is **cross-origin** (higher risk).

### 5. TLS & HTTPS
- Uses Go’s `resp.TLS` to extract certificate details.
- Detects expired certificates.
- Highlights if the site allows HTTP without redirect/HSTS.

### 6. Mini Crawler 🌐
- Can **crawl multiple pages** starting from a seed URL.
- Configurable:
  - `MaxDepth` (e.g., follow links 1–2 levels deep).
  - `MaxPages` limit.
  - `Workers` (concurrent requests).
  - `Rate limit` per second.
  - Same-origin restriction.
- Extracts `<a href>` links, deduplicates, respects fragments.

### 7. Output & Developer Experience
- JSON output with structured findings:
  - `id`, `severity`, `title`, `detail`, `evidence`, `remediation`, `target_url`.
- Severity model (inspired by OWASP):
  - **HIGH** (e.g., no HSTS, insecure auth cookie).
  - **MEDIUM** (weak CSP, missing CSRF).
  - **LOW** (server info leakage).
- Extensible modular design (`headers`, `cookies`, `csp`, `csrf`, `tls`, `crawler`).

---

## Example Usage ⚡
```bash
go run main.go https://example.com > report.json

Sample finding:

{
  "id": "cookie.secure.missing",
  "severity": "HIGH",
  "title": "Auth cookie missing Secure",
  "detail": "Session cookie without Secure can leak over HTTP.",
  "evidence": "Set-Cookie: SESSIONID=12345;",
  "remedy": "Mark cookie as Secure.",
  "target_url": "https://example.com",
  "category": "cookies"
}

1. Unit Tests

Run built-in Go tests (e.g. CSP evaluator logic):

go test ./...


Example CSP test (internal/csp/csp_test.go):

func TestEvaluate(t *testing.T) {
	tests := []struct {
		name string
		csp  string
		want string
	}{
		{"missing", "", "csp.missing"},
		{"weak_inline", "default-src *; script-src 'unsafe-inline'", "csp.weak"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Evaluate(tt.csp)
			found := false
			for _, f := range res.Findings {
				if strings.Contains(f.ID, tt.want) {
					found = true
				}
			}
			if !found {
				t.Errorf("expected finding %s, got %+v", tt.want, res.Findings)
			}
		})
	}
}

2. Local Test Server

Spin up a small Go test server with different scenarios:

mux.HandleFunc("/weak-csp", func(w http.ResponseWriter, r *http.Request) {
  w.Header().Set("Content-Security-Policy", "default-src *; script-src 'unsafe-inline'")
  w.Header().Set("Server", "LeakServer/1.0")
  w.Write([]byte(`<form method="POST" action="/delete"></form>`))
})


Run the scanner against it:

go run main.go http://localhost:8081


Expected findings:

Weak CSP (unsafe-inline, *)

Server header leakage

CSRF token missing on POST form

3. Real-World Functional Checks

⚠️ Only scan systems you own or have permission to test.
For safe external testing, use public demo sites:

Expired TLS → https://expired.badssl.com

Self-signed TLS → https://self-signed.badssl.com

Custom headers → https://httpbin.org

Example:

go run main.go https://expired.badssl.com


Should return a finding:
"id": "tls.cert.expired"

Roadmap 🗺️

 Header checks

 Cookie analysis

 CSRF detection

 TLS inspection

 CSP evaluator

 Mini crawler

 Open redirect & XSS heuristics

 Markdown/HTML report generator

 CI tests with golden JSON files

Disclaimer ⚠️

This tool is intended for educational and defensive purposes only.
Do not scan systems you don’t own or have explicit permission to test.