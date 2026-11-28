package main

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// newHTTPProxyServer builds the HTTP/HTTPS proxy (CONNECT tunnels + plain
// absolute-URI requests) that forwards through the same upstream chain.
func (a *App) newHTTPProxyServer() *http.Server {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           a.dynamicDial,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   20 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	return &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer recoverToLog("http-proxy")
			a.serveHTTPProxy(w, r, tr)
		}),
		// A client may open the proxy connection and only send its request much
		// later (browsers and phone apps keep sockets idle for minutes). A short
		// ReadHeaderTimeout kills those sockets and shows up as "connects but
		// times out", so keep it generous.
		ReadHeaderTimeout: 300 * time.Second,
		IdleTimeout:       600 * time.Second,
		WriteTimeout:      0,
		ErrorLog:          nil,
	}
}

// dynamicDial resolves the current config on every dial so live setting changes
// apply to new connections without breaking existing ones.
func (a *App) dynamicDial(ctx context.Context, network, addr string) (net.Conn, error) {
	return a.dialerFor(a.snapshot()).DialContext(ctx, network, addr)
}

func (a *App) serveHTTPProxy(w http.ResponseWriter, r *http.Request, tr *http.Transport) {
	cfg := a.snapshot()
	sess := trackClient("HTTP", r.RemoteAddr)
	defer sess.done()

	if r.ContentLength > 0 {
		sess.Up.Add(r.ContentLength)
	}

	if cfg.AuthEnabled && cfg.Username != "" {
		if !proxyAuthOK(r, cfg.Username, cfg.Password) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="ShareNet"`)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusProxyAuthRequired)
			_, _ = io.WriteString(w, "407 proxy authentication required")
			return
		}
	}

	if r.Method == http.MethodConnect {
		a.tunnelHTTP(w, r, cfg, sess)
		return
	}

	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "this is a proxy server; send absolute URLs or CONNECT", http.StatusBadRequest)
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Keep-Alive")
	out.Header.Del("Te")
	out.Header.Del("Trailer")
	out.Header.Del("Upgrade")
	out.Header.Set("Connection", "close")
	if out.URL.Scheme == "" {
		out.URL.Scheme = "http"
	}

	// Buffered responses (chunked, unknown length) must reach the client as they
	// arrive; otherwise clients time out waiting for the first byte.
	resp, err := tr.RoundTrip(out)
	if err != nil {
		a.addLog("warn", "HTTP "+out.URL.String()+" : "+err.Error())
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	hop := map[string]bool{
		"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
		"Proxy-Authorization": true, "Te": true, "Trailer": true,
		"Transfer-Encoding": true, "Upgrade": true,
	}
	for k, vv := range resp.Header {
		if hop[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	// We always close the client connection after one response, so a
	// Content-Length mismatch can never leave the client hanging.
	w.Header().Set("Connection", "close")
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = io.Copy(&countWriter{w: w, n: &sess.Down}, resp.Body)
	}
}

func (a *App) tunnelHTTP(w http.ResponseWriter, r *http.Request, cfg Config, sess *ClientSession) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	c, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rc, err := a.dialerFor(cfg).DialContext(ctx, "tcp", r.Host)
	if err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		a.addLog("warn", "HTTP CONNECT "+r.Host+" : "+err.Error())
		return
	}
	defer rc.Close()

	if _, err := rw.WriteString("HTTP/1.1 200 Connection established\r\nProxy-Agent: ShareNet/" + appVersion + "\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	a.addConn()
	defer a.doneConn()
	pipeCounted(c, rw.Reader, rc, sess)
}

func proxyAuthOK(r *http.Request, user, pass string) bool {
	h := r.Header.Get("Proxy-Authorization")
	if h == "" {
		return false
	}
	const prefix = "basic "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return false
	}
	u, p, found := strings.Cut(string(raw), ":")
	if !found {
		return false
	}
	return u == user && p == pass
}
