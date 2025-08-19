package main

import (
	"context"
	"sort"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"flag"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/net/html"

	"vulnerability-scanner/internal/crawl"
)

/* ===================== Types ===================== */

type Finding struct {
	ID        string `json:"id"`
	Severity  string `json:"severity"` // HIGH | MEDIUM | LOW | INFO
	Category  string `json:"category"` // headers | cookies | csrf | tls | fetch | csp
	Title     string `json:"title"`
	Detail    string `json:"detail,omitempty"`
	Evidence  string `json:"evidence,omitempty"`
	Remedy    string `json:"remedy,omitempty"`
	TargetURL string `json:"target_url"`
}

/* ===================== HTTP Client ===================== */

func httpClient(timeout time.Duration, insecure bool) *http.Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          50,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecure, // ← čia valdoma flag’u
		},
	}
	
	return &http.Client{Transport: tr, Timeout: timeout}
}


func fetch(ctx context.Context, client *http.Client, raw string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "RokasSecScanner/1.0")
	return client.Do(req)
}

/* ===================== Header Analysis ===================== */

func analyzeHeaders(u string, resp *http.Response) []Finding {
	var f []Finding
	h := resp.Header
	get := func(k string) string { return strings.Join(h.Values(k), ", ") }

	// HSTS
	sts := get("Strict-Transport-Security")
	if sts == "" {
		f = append(f, Finding{
			ID: "hsts.missing", Severity: "HIGH", Category: "headers",
			Title: "HSTS header missing",
			Detail: "Strict-Transport-Security is not set; users can be downgraded to HTTP.",
			Remedy: "Add: Strict-Transport-Security: max-age=15552000; includeSubDomains; preload",
			TargetURL: u,
		})
	} else {
		if !strings.Contains(sts, "max-age=") || !strings.Contains(sts, "includeSubDomains") {
			f = append(f, Finding{
				ID: "hsts.weak", Severity: "MEDIUM", Category: "headers",
				Title: "HSTS is present but weak",
				Detail: "Recommended: max-age≥15552000, includeSubDomains, preload.",
				Evidence: sts, TargetURL: u,
				Remedy: "Use: max-age=15552000; includeSubDomains; preload",
			})
		}
	}

	// CSP (presence and quick quality)
	csp := get("Content-Security-Policy")
	if csp == "" {
		f = append(f, Finding{
			ID: "csp.missing", Severity: "MEDIUM", Category: "csp",
			Title: "CSP header missing",
			Detail: "No Content-Security-Policy; increases XSS and injection risk.",
			Remedy: "Add a restrictive CSP; avoid 'unsafe-inline' and wildcards.",
			TargetURL: u,
		})
	} else {
		lcsp := strings.ToLower(csp)
		if strings.Contains(lcsp, "'unsafe-inline'") || strings.Contains(lcsp, "'unsafe-eval'") || strings.Contains(csp, "*") || strings.Contains(lcsp, "data:") || strings.Contains(lcsp, "blob:") {
			f = append(f, Finding{
				ID: "csp.weak", Severity: "MEDIUM", Category: "csp",
				Title: "CSP contains weak directives or broad sources",
				Detail: "Found unsafe-inline/unsafe-eval, wildcard, data:, or blob:.",
				Evidence: csp, TargetURL: u,
				Remedy: "Use nonces/hashes; pin exact hosts; remove unsafe directives.",
			})
		}
		if !strings.Contains(lcsp, "frame-ancestors") && get("X-Frame-Options") == "" {
			f = append(f, Finding{
				ID: "clickjacking.protection.missing", Severity: "MEDIUM", Category: "headers",
				Title: "No clickjacking protection",
				Detail: "Missing both X-Frame-Options and CSP frame-ancestors.",
				Remedy: "Set X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors.",
				TargetURL: u,
			})
		}
	}

	// Referrer-Policy
	if get("Referrer-Policy") == "" {
		f = append(f, Finding{
			ID: "referrer-policy.missing", Severity: "LOW", Category: "headers",
			Title: "Referrer-Policy missing",
			Detail: "Referrer may leak sensitive paths to third parties.",
			Remedy: "Use strict-origin-when-cross-origin or stricter.",
			TargetURL: u,
		})
	}

	// Info leakage
	if sv := get("Server"); sv != "" {
		f = append(f, Finding{
			ID: "server.header.leak", Severity: "LOW", Category: "headers",
			Title: "Server header reveals technology",
			Detail: "Exposed server/stack can help attackers fingerprint.",
			Evidence: sv, TargetURL: u,
			Remedy: "Remove or normalize the Server header.",
		})
	}
	if xp := get("X-Powered-By"); xp != "" {
		f = append(f, Finding{
			ID: "x-powered-by.leak", Severity: "LOW", Category: "headers",
			Title: "X-Powered-By header reveals technology",
			Detail: "Leaking framework/version increases risk.",
			Evidence: xp, TargetURL: u,
			Remedy: "Remove X-Powered-By.",
		})
	}

	return f
}

/* ===================== Cookie Analysis ===================== */

func analyzeCookies(u string, resp *http.Response) []Finding {
	var f []Finding
	for _, sc := range resp.Header.Values("Set-Cookie") {
		name := strings.SplitN(sc, "=", 2)[0]
		l := strings.ToLower(sc)
		isSession := strings.Contains(strings.ToLower(name), "sess") || strings.Contains(strings.ToLower(name), "auth")

		if isSession {
			if !strings.Contains(l, "secure") {
				f = append(f, Finding{
					ID: "cookie.secure.missing", Severity: "HIGH", Category: "cookies",
					Title: "Auth cookie missing Secure",
					Detail: "Session cookie without Secure can leak over HTTP.",
					Evidence: sc, Remedy: "Mark cookie as Secure.", TargetURL: u,
				})
			}
			if !strings.Contains(l, "httponly") {
				f = append(f, Finding{
					ID: "cookie.httponly.missing", Severity: "HIGH", Category: "cookies",
					Title: "Auth cookie missing HttpOnly",
					Detail: "Increases risk of session theft via XSS.",
					Evidence: sc, Remedy: "Mark cookie as HttpOnly.", TargetURL: u,
				})
			}
			if !strings.Contains(l, "samesite") {
				f = append(f, Finding{
					ID: "cookie.samesite.missing", Severity: "MEDIUM", Category: "cookies",
					Title: "Auth cookie missing SameSite",
					Detail: "Lack of SameSite can enable CSRF.",
					Evidence: sc, Remedy: "Use SameSite=Lax or Strict for auth.", TargetURL: u,
				})
			}
		}

		if strings.HasPrefix(name, "__Host-") {
			if strings.Contains(l, "domain=") || !strings.Contains(l, "path=/") || !strings.Contains(l, "secure") {
				f = append(f, Finding{
					ID: "cookie.hostprefix.invalid", Severity: "MEDIUM", Category: "cookies",
					Title: "__Host- cookie misconfigured",
					Detail: "__Host- must be Secure, Path=/, and no Domain.",
					Evidence: sc, Remedy: "Fix attributes to match __Host- rules.", TargetURL: u,
				})
			}
		}
	}
	return f
}

/* ===================== CSRF (HTML forms) ===================== */

func analyzeCSRF(u string, root *html.Node) []Finding {
	var f []Finding

	var eachForm func(*html.Node)
	eachForm = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "form" {
			method := "GET"
			action := ""
			for _, a := range n.Attr {
				switch strings.ToLower(a.Key) {
				case "method":
					method = strings.ToUpper(strings.TrimSpace(a.Val))
				case "action":
					action = a.Val
				}
			}
			// scan inputs/meta for csrf tokens
			hasToken := false
			var scanInputs func(*html.Node)
			scanInputs = func(node *html.Node) {
				if node.Type == html.ElementNode && (node.Data == "input" || node.Data == "meta") {
					for _, attr := range node.Attr {
						if attr.Key == "name" || attr.Key == "id" || attr.Key == "aria-label" || attr.Key == "property" {
							low := strings.ToLower(attr.Val)
							if strings.Contains(low, "csrf") || strings.Contains(low, "token") || strings.Contains(low, "authenticity") {
								hasToken = true
							}
						}
					}
				}
				for c := node.FirstChild; c != nil; c = c.NextSibling {
					scanInputs(c)
				}
			}
			scanInputs(n)

			isStateChanging := method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE"
			crossOrigin := false
			if action != "" {
				if au, err := url.Parse(action); err == nil && au.IsAbs() {
					crossOrigin = true
				}
			}

			if isStateChanging && !hasToken {
				severity := "MEDIUM"
				if crossOrigin {
					severity = "HIGH"
				}
				f = append(f, Finding{
					ID: "csrf.token.missing", Severity: severity, Category: "csrf",
					Title: "Form without CSRF token",
					Detail: fmt.Sprintf("Method=%s, action=%s", method, action),
					Remedy: "Add CSRF token; validate Origin/Referer; use SameSite cookies.",
					TargetURL: u,
				})
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			eachForm(c)
		}
	}
	eachForm(root)

	return f
}

/* ===================== TLS ===================== */

func analyzeTLS(u string, resp *http.Response) []Finding {
    var f []Finding
    if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
        return f
    }
    cert := resp.TLS.PeerCertificates[0] // leaf

    if time.Now().After(cert.NotAfter) {
        f = append(f, Finding{
            ID: "tls.cert.expired", Severity: "HIGH", Category: "tls",
            Title: "TLS certificate expired",
            Detail: fmt.Sprintf("Expired on %s", cert.NotAfter),
            Remedy: "Renew the certificate.",
            TargetURL: u,
        })
        return f
    }
    if time.Until(cert.NotAfter) < 30*24*time.Hour {
        f = append(f, Finding{
            ID: "tls.cert.soon_expire", Severity: "MEDIUM", Category: "tls",
            Title: "TLS certificate expiring soon",
            Detail: fmt.Sprintf("Expires on %s", cert.NotAfter),
            Remedy: "Renew before expiry.",
            TargetURL: u,
        })
    }
    return f
}

/* ===================== HTML Parse Helper ===================== */

func parseHTML(resp *http.Response) (*html.Node, error) {
	return html.Parse(resp.Body)
}

/* ===================== SORT ===================== */

func severityRank(s string) int {
	switch s {
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0 // INFO ar nežinoma
	}
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		si, sj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if si != sj {
			return si > sj // aukštesnė pirmiau
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		if findings[i].Title != findings[j].Title {
			return findings[i].Title < findings[j].Title
		}
		// stabilumas pagal URL
		return findings[i].TargetURL < findings[j].TargetURL
	})
}

func exitCode(findings []Finding) int {
	code := 0
	for _, f := range findings {
		switch f.Severity {
		case "HIGH":
			return 2 // aukščiausias
		case "MEDIUM":
			if code < 1 {
				code = 1
			}
		}
	}
	return code
}


/* ===================== MAIN ===================== */

func main() {
	// CLI flags
	crawlMode := flag.Bool("crawl", true, "Enable crawler mode")
	maxDepth := flag.Int("max-depth", 1, "Max crawl depth")
	maxPages := flag.Int("max-pages", 40, "Max pages to crawl")
	rate := flag.Int("rate", 3, "Max requests per second")
	timeout := flag.Duration("timeout", 10*time.Second, "Per-request timeout")
	pretty := flag.Bool("pretty", false, "Pretty-print findings instead of JSON")
	insecure := flag.Bool("insecure", false, "Skip TLS verification (testing only)")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Println("Usage: scanner [flags] <url>")
		flag.PrintDefaults()
		os.Exit(1)
	}
	target := flag.Arg(0)
	fmt.Printf("Scanning %s ...\n", target)

	client := httpClient(12*time.Second, *insecure)
	var findings []Finding

	if *crawlMode {
		// --- Crawl multiple pages ---
		pages := crawl.Crawl(target, crawl.Config{
			MaxDepth:       *maxDepth,
			MaxPages:       *maxPages,
			Workers:        6,
			RatePerSecond:  *rate,
			Timeout:        *timeout,
			SameOriginOnly: true,
		}, func(ctx context.Context, raw string) (*http.Response, error) {
			req, _ := http.NewRequestWithContext(ctx, "GET", raw, nil)
			req.Header.Set("User-Agent", "RokasSecScanner/1.3")
			return client.Do(req)
		})

		for p := range pages {
			if p.Err != nil || p.Response == nil {
				findings = append(findings, Finding{
					ID: "fetch.error", Severity: "INFO", Category: "fetch",
					Title: "Request error", Detail: fmt.Sprintf("%v", p.Err), TargetURL: p.URL,
				})
				continue
			}
			// --- Analyses ---
			findings = append(findings, analyzeHeaders(p.URL, p.Response)...)
			findings = append(findings, analyzeCookies(p.URL, p.Response)...)
			findings = append(findings, analyzeTLS(p.URL, p.Response)...)

			root, err := html.Parse(p.Response.Body)
			if err == nil && root != nil {
				findings = append(findings, analyzeCSRF(p.URL, root)...)
			}
			p.Response.Body.Close()
		}

	} else {
		// --- Single page mode ---
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		resp, err := fetch(ctx, client, target)
		if err != nil {
			findings = append(findings, Finding{
				ID: "fetch.error", Severity: "INFO", Category: "fetch",
				Title: "Request error", Detail: err.Error(), TargetURL: target,
			})
		} else {
			defer resp.Body.Close()
			findings = append(findings, analyzeHeaders(target, resp)...)
			findings = append(findings, analyzeCookies(target, resp)...)
			findings = append(findings, analyzeTLS(target, resp)...)
			root, err := html.Parse(resp.Body)
			if err == nil && root != nil {
				findings = append(findings, analyzeCSRF(target, root)...)
			}
		}
	}
sortFindings(findings)
	// --- Output ---
if *pretty {
	if len(findings) == 0 {
		fmt.Println("\nNo findings 🎉")
		return
	}
	fmt.Println("\n=== Findings ===")
	for _, f := range findings {
		fmt.Printf("[%s] (%s) %s -> %s\n", f.Severity, f.Category, f.Title, f.TargetURL)
        if f.Detail != "" {
            fmt.Printf("   Detail: %s\n", f.Detail)
        }
		if f.Evidence != "" {
			fmt.Printf("   Evidence: %s\n", f.Evidence)
		}
		if f.Remedy != "" {
			fmt.Printf("   Remedy: %s\n", f.Remedy)
		}
	}
} else {
	if findings == nil { findings = []Finding{} } // <— kad nebūtų `null`
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(findings)
}
os.Exit(exitCode(findings))
}
