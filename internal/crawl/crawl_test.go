package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// --- helpers ---

func makeFetch(c *http.Client) FetchFunc {
	return func(ctx context.Context, raw string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
		if err != nil {
			return nil, err
		}
		return c.Do(req)
	}
}

func collectPages(ch <-chan Page) []Page {
	var out []Page
	for p := range ch {
		// always close body if present to avoid leaks
		if p.Response != nil && p.Response.Body != nil {
			p.Response.Body.Close()
		}
		out = append(out, p)
	}
	return out
}

// --- tests ---

func TestCrawl_DepthAndSameOrigin(t *testing.T) {
	mux := http.NewServeMux()
	// depth 0 -> depth 1 -> depth 2
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`
			<html><body>
			  <a href="/a">/a</a>
			  <a href="https://external.example.org/x">external</a>
			  <a href="#frag">fragment</a>
			</body></html>`))
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<a href="/b">to b</a>`))
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<p>end</p>`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := Config{
		MaxDepth:       1,   // should visit "/" and "/a", but NOT "/b"
		MaxPages:       10,
		Workers:        3,
		RatePerSecond:  20,
		Timeout:        2 * time.Second,
		SameOriginOnly: true, // should ignore external link
	}

	pages := Crawl(srv.URL, cfg, makeFetch(srv.Client()))
	got := collectPages(pages)

	// gather URLs seen
	seen := map[string]bool{}
	for _, p := range got {
		seen[p.URL] = true
	}

	// Expect: root and /a. Not /b, not external, not fragments.
	if !seen[srv.URL] {
		t.Fatalf("root not seen")
	}
	if !seen[srv.URL+"/a"] {
		t.Fatalf("/a not seen")
	}
	if seen[srv.URL+"/b"] {
		t.Fatalf("unexpected visit to /b (depth exceeded)")
	}
	for u := range seen {
		if strings.Contains(u, "external.example.org") {
			t.Fatalf("should not follow external origin: %s", u)
		}
		if strings.Contains(u, "#") {
			t.Fatalf("should not keep fragment URLs: %s", u)
		}
	}
}

func TestCrawl_MaxPagesLimit(t *testing.T) {
	mux := http.NewServeMux()
	// produce many links
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`
			<a href="/1">1</a><a href="/2">2</a><a href="/3">3</a>
			<a href="/4">4</a><a href="/5">5</a><a href="/6">6</a>`))
	})
	mux.HandleFunc("/1", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/2", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/3", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/4", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/5", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/6", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := Config{
		MaxDepth:       1,
		MaxPages:       3,   // hard cap
		Workers:        5,
		RatePerSecond:  50,
		Timeout:        time.Second,
		SameOriginOnly: true,
	}

	pages := Crawl(srv.URL, cfg, makeFetch(srv.Client()))
	got := collectPages(pages)

	if len(got) > cfg.MaxPages {
		t.Fatalf("expected at most %d pages, got %d", cfg.MaxPages, len(got))
	}
}

func TestCrawl_RateLimit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>`))
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := Config{
		MaxDepth:       1,
		MaxPages:       4,  // root + 3 links
		Workers:        10, // plenty of workers
		RatePerSecond:  2,  // throttle to ~2 req/s
		Timeout:        2 * time.Second,
		SameOriginOnly: true,
	}

	start := time.Now()
	pages := Crawl(srv.URL, cfg, makeFetch(srv.Client()))
	_ = collectPages(pages)
	elapsed := time.Since(start)

	// We expect at least ~2 seconds for ~4 requests at 2 rps (plus small overhead).
	if elapsed < 1800*time.Millisecond {
		t.Fatalf("rate limit seems ignored, finished too fast: %v", elapsed)
	}
}

func TestCrawl_RequestTimeout(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// slow response beyond timeout
		time.Sleep(150 * time.Millisecond)
		w.Write([]byte("slow"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := Config{
		MaxDepth:       0,
		MaxPages:       1,
		Workers:        1,
		RatePerSecond:  100,
		Timeout:        50 * time.Millisecond, // aggressive timeout
		SameOriginOnly: true,
	}

	pages := Crawl(srv.URL, cfg, makeFetch(srv.Client()))
	got := collectPages(pages)
	if len(got) != 1 {
		t.Fatalf("expected 1 page, got %d", len(got))
	}
	if got[0].Err == nil {
		t.Fatalf("expected timeout error, got nil")
	}
}

func TestExtractLinks_RelativeAbsoluteAndFragments(t *testing.T) {
	// Ensure extractLinks ignores fragments and resolves relative links.
	body := `<a href="/rel">rel</a><a href="https://x.test/a">abs</a><a href="#frag">frag</a>`
	rec := httptest.NewRecorder()
	rec.WriteString(body)
	resp := rec.Result()
	defer resp.Body.Close()

	links := extractLinks(resp, "https://site.test/base")
	seen := map[string]bool{}
	for _, l := range links {
		seen[l] = true
	}
	if !seen["https://site.test/rel"] {
		t.Fatalf("expected resolved relative link, got: %#v", links)
	}
	if !seen["https://x.test/a"] {
		t.Fatalf("expected absolute link, got: %#v", links)
	}
	for _, l := range links {
		if strings.Contains(l, "#") {
			t.Fatalf("fragment link should be skipped: %s", l)
		}
	}
}
