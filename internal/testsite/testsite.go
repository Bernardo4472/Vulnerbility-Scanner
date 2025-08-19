package testsite

import (
	"net/http"
)

func Handler() http.Handler {
	mux := http.NewServeMux()

	// Root: no security headers
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
      <a href="/weak-csp">Weak CSP</a>
      <a href="/form-good">Good Form</a>
      <a href="/form-bad">Bad Form</a>
    </body></html>`))
	})

	// Weak CSP + leaking headers
	mux.HandleFunc("/weak-csp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src *; script-src 'unsafe-inline' *")
		w.Header().Set("Server", "SuperServer/9.9")
		w.Header().Add("Set-Cookie", "SESSIONID=abc123; Path=/") // no Secure/HttpOnly/SameSite
		w.Write([]byte(`<html><body>Weak CSP page</body></html>`))
	})

	// Good form (has CSRF)
	mux.HandleFunc("/form-good", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; object-src 'none'")
		w.Write([]byte(`
      <html><body>
        <form method="POST" action="/submit">
          <input type="hidden" name="csrf-token" value="xyz">
          <input type="text" name="q">
        </form>
      </body></html>`))
	})

	// Bad form (no CSRF, POST)
	mux.HandleFunc("/form-bad", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`
      <html><body>
        <form method="POST" action="/delete-account">
          <input type="text" name="confirm">
        </form>
      </body></html>`))
	})

	return mux
}
