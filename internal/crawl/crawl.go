package crawl

import (
	"bytes"
    "io"
	"net/url"
	"sync"
	"time"
	"context"
	"net/http"
	"golang.org/x/net/html"
	"strings"
)

type Page struct {
	URL      string
	Response *http.Response
	Err      error
}

type Config struct {
	MaxDepth       int           // e.g. 1 or 2
	MaxPages       int           // e.g. 50
	Workers        int           // e.g. 5-10
	RatePerSecond  int           // e.g. 3 (simple token-bucket-like)
	Timeout        time.Duration // per request
	SameOriginOnly bool
}

type FetchFunc func(ctx context.Context, raw string) (*http.Response, error)

func Crawl(seed string, cfg Config, fetch FetchFunc) <-chan Page {
    out := make(chan Page)
    go func() {
        defer close(out)

        startURL, err := url.Parse(seed)
        if err != nil { out <- Page{URL: seed, Err: err}; return }

        type item struct{ u string; d int }

        queue := make(chan item, cfg.MaxPages)
        seen := make(map[string]struct{})
        seenMu := sync.Mutex{}
        var wg sync.WaitGroup                 // <— turi skaičiuoti ENQUEUE
        sem := make(chan struct{}, cfg.Workers)

        tick := time.NewTicker(time.Second / time.Duration(max(1, cfg.RatePerSecond)))
        defer tick.Stop()

        ctx := context.Background()

        enqueue := func(u string, depth int) {
            if depth > cfg.MaxDepth { return }
            seenMu.Lock()
            if len(seen) >= cfg.MaxPages {
                seenMu.Unlock(); return
            }
            if _, ok := seen[u]; ok {
                seenMu.Unlock(); return
            }
            seen[u] = struct{}{}
            seenMu.Unlock()

            wg.Add(1)                 // <— PADIDINAM prieš įdedant
            queue <- item{u: u, d: depth}
        }

        // start seed
        enqueue(seed, 0)

        // uždarytojas: kai nebelieka darbų, uždarom queue, kad išeitų range
        go func() {
            wg.Wait()
            close(queue)
        }()

        for it := range queue {
            <-tick.C
            sem <- struct{}{}
            go func(it item) {
                defer func() { <-sem; wg.Done() }()   // <— sumažinam skaitiklį BAIGĘ

                ctxReq, cancel := context.WithTimeout(ctx, cfg.Timeout)
                defer cancel()

                resp, err := fetch(ctxReq, it.u)
                out <- Page{URL: it.u, Response: resp, Err: err}
                if err != nil || resp == nil { return }
                defer resp.Body.Close()

                if it.d >= cfg.MaxDepth { return }

                // čia tavo extractLinks (su body restore, jei naudoji)
                links := extractLinks(resp, it.u)
                for _, l := range links {
                    if cfg.SameOriginOnly && !sameOrigin(startURL, l) { continue }
                    enqueue(l, it.d+1)               // <— ENQUEUE didins wg
                }
            }(it)
        }
    }()
    return out
}


func extractLinks(resp *http.Response, base string) []string {
    // Read body into buffer (cap to 1MB)
    const max = 1 << 20 // 1 MiB
    lr := &io.LimitedReader{R: resp.Body, N: max}
    buf, err := io.ReadAll(lr)
    if err != nil {
        return nil
    }

    // Restore resp.Body for the caller (analyzers still need it)
    resp.Body.Close()
    resp.Body = io.NopCloser(bytes.NewReader(buf))

    // Parse links from our copy
    doc, err := html.Parse(bytes.NewReader(buf))
    if err != nil {
        return nil
    }

    var out []string
    var f func(*html.Node)
    f = func(n *html.Node) {
        if n.Type == html.ElementNode && n.Data == "a" {
            for _, a := range n.Attr {
                if a.Key == "href" {
                    if u := resolve(base, a.Val); u != "" && isHTTP(u) && !isFragment(u) {
                        out = append(out, u)
                    }
                }
            }
        }
        for c := n.FirstChild; c != nil; c = c.NextSibling {
            f(c)
        }
    }
    f(doc)
    return dedupe(out)
}

func resolve(base, ref string) string {
	bu, err := url.Parse(base); if err != nil { return "" }
	ru, err := url.Parse(strings.TrimSpace(ref)); if err != nil { return "" }
	return bu.ResolveReference(ru).String()
}

func isHTTP(u string) bool {
	pu, err := url.Parse(u); if err != nil { return false }
	return pu.Scheme == "http" || pu.Scheme == "https"
}
func isFragment(u string) bool {
	pu, _ := url.Parse(u); return pu.Fragment != ""
}
func sameOrigin(a *url.URL, raw string) bool {
	b, err := url.Parse(raw); if err != nil { return false }
	return a.Scheme == b.Scheme && a.Host == b.Host
}
func dedupe(in []string) []string {
	m := map[string]struct{}{}; out := make([]string,0,len(in))
	for _, v := range in { if _,ok:=m[v]; !ok { m[v]=struct{}{}; out=append(out,v) } }
	return out
}
func max(a,b int) int { if a>b {return a}; return b }
