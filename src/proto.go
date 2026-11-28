package main

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// ---- persistent log ------------------------------------------------------
// Everything the UI shows is also appended to sharenet.log next to the exe,
// so the reason the app closed is still readable afterwards.

var (
	logMu       sync.Mutex
	logHandle   *os.File
	logPathOnce string
)

func logPath() string {
	if logPathOnce != "" {
		return logPathOnce
	}
	logPathOnce = filepath.Join(filepath.Dir(resolveConfigPath()), "sharenet.log")
	return logPathOnce
}

func openLogFile() {
	p := logPath()
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	if st, err2 := f.Stat(); err2 == nil && st.Size() > 1<<20 {
		_ = f.Close()
		_ = os.Remove(p + ".1")
		_ = os.Rename(p, p+".1")
		f, err = os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return
		}
	}
	logMu.Lock()
	logHandle = f
	logMu.Unlock()
}

func writeLogLine(level, msg string) {
	logMu.Lock()
	defer logMu.Unlock()
	if logHandle == nil {
		return
	}
	ts := time.Now().Format("2006-01-02 15:04:05")
	fmt.Fprintf(logHandle, "%s [%-5s] %s\n", ts, level, msg)
	_ = logHandle.Sync()
}

// runMarker lets the next start know whether the previous run ended cleanly.
const runMarkerName = "sharenet.running"

func runMarkerPath() string {
	return filepath.Join(filepath.Dir(resolveConfigPath()), runMarkerName)
}

// markRunning returns a description of the previous session when it did not end
// with a clean exit (crash, kill, power loss).
var (
	markerMu    sync.Mutex
	markerPID   int
	markerStart string
)

func writeMarker() {
	markerMu.Lock()
	defer markerMu.Unlock()
	line := fmt.Sprintf("pid=%d started=%s last_alive=%s",
		markerPID, markerStart, time.Now().Format("2006-01-02 15:04:05"))
	_ = os.WriteFile(runMarkerPath(), []byte(line), 0o644)
}

// touchMarker refreshes the "last seen alive" stamp, so the next start can tell
// roughly when the previous session stopped responding.
func touchMarker() {
	markerMu.Lock()
	empty := markerPID == 0
	markerMu.Unlock()
	if empty {
		return
	}
	writeMarker()
}

func markRunning() string {
	prev := ""
	if b, err := os.ReadFile(runMarkerPath()); err == nil {
		prev = strings.TrimSpace(string(b))
	}
	markerMu.Lock()
	markerPID = os.Getpid()
	markerStart = time.Now().Format("2006-01-02 15:04:05")
	markerMu.Unlock()
	writeMarker()
	return prev
}

func markCleanExit(reason string) {
	markerMu.Lock()
	markerPID = 0
	markerMu.Unlock()
	_ = os.Remove(runMarkerPath())
	writeLogLine("exit", reason)
}

// tuneConn keeps long-lived tunnels alive through NAT and avoids small-packet
// latency. Mobile networks silently drop idle TCP sockets without keepalive.
func tuneConn(c net.Conn) {
	type netConner interface{ NetConn() net.Conn }
	if nc, ok := c.(netConner); ok {
		c = nc.NetConn()
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
		_ = tc.SetNoDelay(true)
	}
}

// recoverToLog converts a panic in a goroutine into a log entry instead of a
// silent process death.
func recoverToLog(where string) {
	if r := recover(); r != nil {
		writeLogLine("fatal", fmt.Sprintf("panic in %s: %v\n%s", where, r, debug.Stack()))
	}
}

// ---- subscription + share links -----------------------------------------

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}

func randomPassword(n int) string {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "changeme"
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// linkFor builds one share link. proto is vless, ss, socks5 or http.
func (a *App) linkFor(proto, host string) string {
	cfg := a.snapshot()
	auth := ""
	if cfg.AuthEnabled && cfg.Username != "" {
		auth = url.UserPassword(cfg.Username, cfg.Password).String() + "@"
	}
	switch proto {
	case "trojan":
		if !cfg.TrojanEnabled || cfg.TrojanPassword == "" {
			return ""
		}
		q := url.Values{
			"security":      {"tls"},
			"type":          {"tcp"},
			"headerType":    {"none"},
			"sni":           {host},
			"allowInsecure": {"1"},
			"alpn":          {"http/1.1"},
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s",
			url.QueryEscape(cfg.TrojanPassword), host, cfg.TrojanPort, q.Encode(), url.PathEscape("ShareNet-Trojan"))
	case "vless":
		if !cfg.VLESSEnabled || cfg.VLESSUUID == "" {
			return ""
		}
		q := url.Values{
			"encryption": {"none"},
			"security":   {"none"},
			"type":       {"tcp"},
			"headerType": {"none"},
		}
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s",
			cfg.VLESSUUID, host, cfg.VLESSPort, q.Encode(), url.PathEscape("ShareNet-VLESS"))
	case "ss":
		if !cfg.SSEnabled || cfg.SSPassword == "" {
			return ""
		}
		userinfo := base64.RawURLEncoding.EncodeToString([]byte(cfg.SSMethod + ":" + cfg.SSPassword))
		return fmt.Sprintf("ss://%s@%s:%d#%s", userinfo, host, cfg.SSPort, url.PathEscape("ShareNet-SS"))
	case "socks5":
		if !cfg.SocksEnabled {
			return ""
		}
		return fmt.Sprintf("socks5://%s%s:%d#%s", auth, host, cfg.SocksPort, url.PathEscape("ShareNet-SOCKS5"))
	case "http":
		if !cfg.HTTPEnabled {
			return ""
		}
		return fmt.Sprintf("http://%s%s:%d#%s", auth, host, cfg.HTTPPort, url.PathEscape("ShareNet-HTTP"))
	}
	return ""
}

// publicLinks builds every share link other devices can import, using host as
// the server address.
func (a *App) publicLinks(host string) []string {
	var out []string
	for _, p := range []string{"trojan", "vless", "ss", "socks5", "http"} {
		if l := a.linkFor(p, host); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (a *App) subscriptionURL(host string) string {
	cfg := a.snapshot()
	if !cfg.SubEnabled {
		return ""
	}
	return fmt.Sprintf("http://%s:%d/sub/%s", host, cfg.SubPort, cfg.SubToken)
}

func (a *App) subscriptionHTTPSURL(host string) string {
	cfg := a.snapshot()
	if !cfg.SubEnabled {
		return ""
	}
	return fmt.Sprintf("https://%s:%d/sub/%s", host, cfg.SubHTTPSPort, cfg.SubToken)
}

func (a *App) startSub() error {
	cfg := a.snapshot()
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.listenHost(), fmt.Sprint(cfg.SubPort)))
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/sub/", a.handleSub)
	a.addSetupRoutes(mux)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 20 * time.Second}
	a.mu.Lock()
	a.subLn = ln
	a.subSrv = srv
	a.mu.Unlock()
	go func() { _ = srv.Serve(ln) }()
	a.addLog("ok", fmt.Sprintf("سابسکریپشن روی پورت %d فعال شد", cfg.SubPort))
	return nil
}

// startSubTLS serves the same subscription over HTTPS with the app certificate.
func (a *App) startSubTLS() error {
	cfg := a.snapshot()
	tlsCfg, err := serverTLSConfig()
	if err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", net.JoinHostPort(cfg.listenHost(), fmt.Sprint(cfg.SubHTTPSPort)), tlsCfg)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/sub/", a.handleSub)
	mux.HandleFunc("/cert", a.handleCertDownload)
	a.addSetupRoutes(mux)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 20 * time.Second}
	a.mu.Lock()
	a.subTLSLn = ln
	a.subTLSSrv = srv
	a.mu.Unlock()
	go func() { _ = srv.Serve(ln) }()
	a.addLog("ok", fmt.Sprintf("سابسکریپشن HTTPS روی پورت %d فعال شد", cfg.SubHTTPSPort))
	return nil
}

// handleCertDownload lets a device fetch the self-signed certificate so the
// HTTPS subscription can be trusted instead of skipped.
func (a *App) handleCertDownload(w http.ResponseWriter, r *http.Request) {
	b, err := os.ReadFile(certPath())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", "attachment; filename=sharenet-cert.pem")
	_, _ = w.Write(b)
}

func (a *App) handleSub(w http.ResponseWriter, r *http.Request) {
	cfg := a.snapshot()
	path := strings.TrimPrefix(r.URL.Path, "/sub/")
	if i := strings.IndexByte(path, '/'); i >= 0 {
		path = path[:i]
	}
	if subtle.ConstantTimeCompare([]byte(path), []byte(cfg.SubToken)) != 1 {
		http.NotFound(w, r)
		return
	}

	host := a.linkHost(r)
	links := a.publicLinks(host)
	if len(links) == 0 {
		http.Error(w, "no protocol enabled", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Profile-Title", "ShareNet")
	if strings.HasSuffix(r.URL.Path, "/clash") {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = io.WriteString(w, a.clashConfig(host))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	body := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
	_, _ = io.WriteString(w, body)
}

// linkHost picks the address the client used to reach us, so a phone that
// downloads the subscription gets links pointing back to the PC's LAN IP.
func (a *App) linkHost(r *http.Request) string {
	if r != nil {
		if h, _, err := net.SplitHostPort(r.Host); err == nil && h != "" {
			if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
				return h
			}
		}
	}
	ifaces := listInterfaces()
	return pickIP(ifaces, a.snapshot().PreferredIP)
}

func (a *App) clashConfig(host string) string {
	cfg := a.snapshot()
	var b strings.Builder
	var names []string
	b.WriteString("mixed-port: 7890\nallow-lan: true\nmode: rule\nlog-level: info\n")
	b.WriteString("proxies:\n")
	if cfg.VLESSEnabled && cfg.VLESSUUID != "" {
		fmt.Fprintf(&b, "  - name: ShareNet-VLESS\n    type: vless\n    server: %s\n    port: %d\n    uuid: %s\n    network: tcp\n    tls: false\n    udp: false\n", host, cfg.VLESSPort, cfg.VLESSUUID)
		names = append(names, "ShareNet-VLESS")
	}
	if cfg.SSEnabled && cfg.SSPassword != "" {
		fmt.Fprintf(&b, "  - name: ShareNet-SS\n    type: ss\n    server: %s\n    port: %d\n    cipher: %s\n    password: \"%s\"\n    udp: false\n", host, cfg.SSPort, cfg.SSMethod, cfg.SSPassword)
		names = append(names, "ShareNet-SS")
	}
	if cfg.TrojanEnabled && cfg.TrojanPassword != "" {
		fmt.Fprintf(&b, "  - name: ShareNet-Trojan\n    type: trojan\n    server: %s\n    port: %d\n    password: \"%s\"\n    sni: %s\n    skip-cert-verify: true\n    udp: false\n", host, cfg.TrojanPort, cfg.TrojanPassword, host)
		names = append(names, "ShareNet-Trojan")
	}
	if cfg.SocksEnabled {
		fmt.Fprintf(&b, "  - name: ShareNet-SOCKS5\n    type: socks5\n    server: %s\n    port: %d\n", host, cfg.SocksPort)
		if cfg.AuthEnabled && cfg.Username != "" {
			fmt.Fprintf(&b, "    username: %s\n    password: \"%s\"\n", cfg.Username, cfg.Password)
		}
		names = append(names, "ShareNet-SOCKS5")
	}
	if cfg.HTTPEnabled {
		fmt.Fprintf(&b, "  - name: ShareNet-HTTP\n    type: http\n    server: %s\n    port: %d\n", host, cfg.HTTPPort)
		if cfg.AuthEnabled && cfg.Username != "" {
			fmt.Fprintf(&b, "    username: %s\n    password: \"%s\"\n", cfg.Username, cfg.Password)
		}
		names = append(names, "ShareNet-HTTP")
	}
	b.WriteString("proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n")
	for _, n := range names {
		fmt.Fprintf(&b, "      - %s\n", n)
	}
	b.WriteString("      - DIRECT\n")
	b.WriteString("rules:\n  - MATCH,PROXY\n")
	return b.String()
}
