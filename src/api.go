package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed web/*
var webFS embed.FS

// defaultUIPort keeps the UI on a stable local address so the window can be
// reopened (or the URL bookmarked) while the proxy keeps running.
const defaultUIPort = 39117

type LogEntry struct {
	Time  string `json:"time"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

type App struct {
	mu       sync.RWMutex
	cfg      Config
	geo      GeoInfo
	geoAt    time.Time
	checking atomic.Bool
	conns    atomic.Int64
	active   atomic.Int64

	socksLn   net.Listener
	httpLn    net.Listener
	httpSrv   *http.Server
	ssLn      net.Listener
	vlessLn   net.Listener
	trojanLn  net.Listener
	subLn     net.Listener
	subSrv    *http.Server
	subTLSLn  net.Listener
	subTLSSrv *http.Server
	socksErr  string
	httpErr   string
	ssErr     string
	vlessErr  string
	trojanErr string
	subErr    string
	subTLSErr string

	setup80Mu  sync.Mutex
	setup80Srv *http.Server
	setup80IP  string

	uiLn    net.Listener
	uiSrv   *http.Server
	token   string
	started time.Time

	logs []LogEntry

	detected    []ProxyCandidate
	systemProxy string

	quit     chan struct{}
	quitOnce sync.Once

	// prevExit describes the previous session when it did not stop cleanly.
	prevExit string
}

func newApp() *App {
	a := &App{
		cfg:     loadConfig(),
		started: time.Now(),
		quit:    make(chan struct{}),
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	a.token = hex.EncodeToString(b)
	return a
}

func (a *App) snapshot() Config {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cfg
}

func (a *App) dialerFor(cfg Config) chain {
	return chain{kind: cfg.UpstreamKind, addr: cfg.UpstreamAddr, user: cfg.UpstreamUser, pass: cfg.UpstreamPass}
}

func (a *App) dialer() chain { return a.dialerFor(a.snapshot()) }

func (a *App) addLog(level, msg string) {
	writeLogLine(level, msg)
	touchMarker()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.logs = append(a.logs, LogEntry{Time: time.Now().Format("15:04:05"), Level: level, Msg: msg})
	if len(a.logs) > 60 {
		a.logs = a.logs[len(a.logs)-60:]
	}
}

func (a *App) addConn() {
	a.conns.Add(1)
	a.active.Add(1)
}

func (a *App) doneConn() { a.active.Add(-1) }

func (a *App) closeQuit() { a.quitOnce.Do(func() { close(a.quit) }) }

// Apply (re)starts the listeners from the current config.
func (a *App) Apply() {
	cfg := a.snapshot()
	a.stopServers()

	var socksErr, httpErr, ssErr, vlessErr, trojanErr, subErr, subTLSErr string
	if cfg.SocksEnabled {
		ln, err := net.Listen("tcp", net.JoinHostPort(cfg.listenHost(), strconv.Itoa(cfg.SocksPort)))
		if err != nil {
			socksErr = friendlyBindError(err, cfg.SocksPort)
			a.addLog("error", "SOCKS5 روی پورت "+strconv.Itoa(cfg.SocksPort)+" بالا نیامد: "+err.Error())
		} else {
			a.mu.Lock()
			a.socksLn = ln
			a.mu.Unlock()
			go a.serveSOCKS(ln)
			a.addLog("ok", "SOCKS5 روی پورت "+strconv.Itoa(cfg.SocksPort)+" فعال شد ("+cfg.listenHost()+")")
		}
	}
	if cfg.HTTPEnabled {
		ln, err := net.Listen("tcp", net.JoinHostPort(cfg.listenHost(), strconv.Itoa(cfg.HTTPPort)))
		if err != nil {
			httpErr = friendlyBindError(err, cfg.HTTPPort)
			a.addLog("error", "HTTP روی پورت "+strconv.Itoa(cfg.HTTPPort)+" بالا نیامد: "+err.Error())
		} else {
			srv := a.newHTTPProxyServer()
			a.mu.Lock()
			a.httpLn = ln
			a.httpSrv = srv
			a.mu.Unlock()
			go func() { _ = srv.Serve(ln) }()
			a.addLog("ok", "HTTP روی پورت "+strconv.Itoa(cfg.HTTPPort)+" فعال شد ("+cfg.listenHost()+")")
		}
	}
	a.mu.Lock()
	a.socksErr = socksErr
	a.httpErr = httpErr
	a.ssErr = ssErr
	a.vlessErr = vlessErr
	a.trojanErr = trojanErr
	a.subErr = subErr
	a.subTLSErr = subTLSErr
	a.mu.Unlock()

	if cfg.SSEnabled {
		ln, err := net.Listen("tcp", net.JoinHostPort(cfg.listenHost(), strconv.Itoa(cfg.SSPort)))
		if err != nil {
			ssErr = friendlyBindError(err, cfg.SSPort)
			a.addLog("error", "Shadowsocks بالا نیامد: "+err.Error())
		} else {
			a.mu.Lock()
			a.ssLn = ln
			a.mu.Unlock()
			go a.serveSS(ln)
			a.addLog("ok", "Shadowsocks ("+cfg.SSMethod+") روی پورت "+strconv.Itoa(cfg.SSPort)+" فعال شد")
		}
	}
	if cfg.VLESSEnabled {
		ln, err := net.Listen("tcp", net.JoinHostPort(cfg.listenHost(), strconv.Itoa(cfg.VLESSPort)))
		if err != nil {
			vlessErr = friendlyBindError(err, cfg.VLESSPort)
			a.addLog("error", "VLESS بالا نیامد: "+err.Error())
		} else {
			a.mu.Lock()
			a.vlessLn = ln
			a.mu.Unlock()
			go a.serveVLESS(ln)
			a.addLog("ok", "VLESS روی پورت "+strconv.Itoa(cfg.VLESSPort)+" فعال شد")
		}
	}
	if cfg.TrojanEnabled {
		ln, err := net.Listen("tcp", net.JoinHostPort(cfg.listenHost(), strconv.Itoa(cfg.TrojanPort)))
		if err != nil {
			trojanErr = friendlyBindError(err, cfg.TrojanPort)
			a.addLog("error", "Trojan بالا نیامد: "+err.Error())
		} else {
			a.mu.Lock()
			a.trojanLn = ln
			a.mu.Unlock()
			go a.serveTrojan(ln)
			a.addLog("ok", "Trojan روی پورت "+strconv.Itoa(cfg.TrojanPort)+" فعال شد (TLS)")
		}
	}
	if cfg.SubEnabled {
		if err := a.startSub(); err != nil {
			subErr = friendlyBindError(err, cfg.SubPort)
			a.addLog("error", "سابسکریپشن بالا نیامد: "+err.Error())
		}
		if err := a.startSubTLS(); err != nil {
			subTLSErr = friendlyBindError(err, cfg.SubHTTPSPort)
			a.addLog("error", "سابسکریپشن HTTPS بالا نیامد: "+err.Error())
		}
	}
	a.mu.Lock()
	a.ssErr = ssErr
	a.vlessErr = vlessErr
	a.trojanErr = trojanErr
	a.subErr = subErr
	a.subTLSErr = subTLSErr
	a.mu.Unlock()

	if cfg.UpstreamKind == "direct" {
		a.addLog("info", "مسیر خروج: خود وی‌پی‌ان/روت ویندوز")
	} else {
		a.addLog("info", "مسیر خروج: زنجیره به "+cfg.UpstreamKind+" روی "+cfg.UpstreamAddr)
	}
}

func friendlyBindError(err error, port int) string {
	msg := err.Error()
	if strings.Contains(msg, "Only one usage") || strings.Contains(msg, "address already in use") {
		return "پورت " + strconv.Itoa(port) + " در حال استفاده است؛ پورت دیگری انتخاب کنید."
	}
	if strings.Contains(msg, "permission") || strings.Contains(msg, "access") {
		return "دسترسی به پورت " + strconv.Itoa(port) + " مجاز نیست."
	}
	return msg
}

func (a *App) stopServers() {
	a.mu.Lock()
	socks := a.socksLn
	httpLn := a.httpLn
	httpSrv := a.httpSrv
	ss := a.ssLn
	vless := a.vlessLn
	trojan := a.trojanLn
	sub := a.subLn
	subSrv := a.subSrv
	subTLS := a.subTLSLn
	subTLSSrv := a.subTLSSrv
	a.socksLn, a.httpLn, a.httpSrv = nil, nil, nil
	a.ssLn, a.vlessLn, a.trojanLn = nil, nil, nil
	a.subLn, a.subSrv = nil, nil
	a.subTLSLn, a.subTLSSrv = nil, nil
	a.mu.Unlock()
	if httpSrv != nil {
		_ = httpSrv.Close()
	}
	if subSrv != nil {
		_ = subSrv.Close()
	}
	if subTLSSrv != nil {
		_ = subTLSSrv.Close()
	}
	for _, ln := range []net.Listener{socks, httpLn, ss, vless, trojan, sub, subTLS} {
		if ln != nil {
			_ = ln.Close()
		}
	}
}

func (a *App) runningSocks() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.socksLn != nil
}

func (a *App) runningHTTP() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.httpLn != nil
}

func (a *App) runningSS() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.ssLn != nil
}

func (a *App) runningVLESS() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.vlessLn != nil
}

func (a *App) runningSub() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.subLn != nil
}

func (a *App) runningTrojan() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.trojanLn != nil
}

func (a *App) runningSubTLS() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.subTLSLn != nil
}

func (a *App) activePorts() []int {
	cfg := a.snapshot()
	var ports []int
	if cfg.SocksEnabled {
		ports = append(ports, cfg.SocksPort)
	}
	if cfg.HTTPEnabled {
		ports = append(ports, cfg.HTTPPort)
	}
	if cfg.SSEnabled {
		ports = append(ports, cfg.SSPort)
	}
	if cfg.VLESSEnabled {
		ports = append(ports, cfg.VLESSPort)
	}
	if cfg.SubEnabled {
		ports = append(ports, cfg.SubPort, cfg.SubHTTPSPort)
	}
	if cfg.TrojanEnabled {
		ports = append(ports, cfg.TrojanPort)
	}
	return ports
}

// excludePorts marks the ports ShareNet listens on so auto-detection never
// suggests our own server as an upstream.
func (a *App) excludePorts() map[int]bool {
	m := map[int]bool{uiPortOverride: true}
	for _, p := range a.activePorts() {
		m[p] = true
	}
	return m
}

// --- geo checks -------------------------------------------------------------

func (a *App) runCheck() {
	if !a.checking.CompareAndSwap(false, true) {
		return
	}
	defer a.checking.Store(false)
	cfg := a.snapshot()
	info := checkGeo(a.dialerFor(cfg), 12*time.Second)
	dip, dcc, dco := directGeo(6 * time.Second)
	info.DirectIP, info.DirectCC, info.DirectCo = dip, dcc, dco
	info.DirectFailed = dip == ""
	a.mu.Lock()
	a.geo = info
	a.geoAt = time.Now()
	a.mu.Unlock()
	if info.OK {
		a.addLog("ok", "IP خروج: "+info.IP+" — "+(info.CountryCode)+" ("+info.Country+")")
	} else {
		a.addLog("warn", "تشخیص IP ناموفق: "+info.Error)
	}
}

// persistGenerated writes the config once at startup so auto-generated
// secrets (SS password, VLESS UUID, subscription token) survive a restart.
func (a *App) persistGenerated() {
	cfg := a.snapshot()
	if err := saveConfig(cfg); err != nil {
		writeLogLine("warn", "config save failed: "+err.Error())
	}
}

func (a *App) startAutoCheck() {
	go func() {
		time.Sleep(400 * time.Millisecond)
		a.runCheck()
		for {
			sec := a.snapshot().AutoCheckSec
			wait := time.Duration(sec) * time.Second
			if sec <= 0 {
				wait = time.Hour
			}
			select {
			case <-a.quit:
				return
			case <-time.After(wait):
				if a.snapshot().AutoCheckSec > 0 {
					a.runCheck()
				}
			}
		}
	}()
}

// --- state ------------------------------------------------------------------

type stateJSON struct {
	OK         bool   `json:"ok"`
	Version    string `json:"version"`
	ConfigPath string `json:"config_path"`

	Config    Config `json:"config"`
	SocksUp   bool   `json:"socks_up"`
	HTTPUp    bool   `json:"http_up"`
	SSUp      bool   `json:"ss_up"`
	VLESSUp   bool   `json:"vless_up"`
	TrojanUp  bool   `json:"trojan_up"`
	SubUp     bool   `json:"sub_up"`
	SubTLSUp  bool   `json:"sub_tls_up"`
	SocksAddr string `json:"socks_addr"`
	HTTPAddr  string `json:"http_addr"`
	SocksErr  string `json:"socks_error"`
	HTTPErr   string `json:"http_error"`
	SSErr     string `json:"ss_error"`
	VLESSErr  string `json:"vless_error"`
	TrojanErr string `json:"trojan_error"`
	SubErr    string `json:"sub_error"`
	SubTLSErr string `json:"sub_tls_error"`

	Links       map[string]string `json:"links"`
	SubURL      string            `json:"sub_url"`
	SubHTTPSURL string            `json:"sub_https_url"`
	CertPath    string            `json:"cert_path"`
	CertInfo    string            `json:"cert_info"`
	LogPath     string            `json:"log_path"`
	PrevExit    string            `json:"prev_exit"`

	Geo       GeoInfo `json:"geo"`
	GeoAgeSec int64   `json:"geo_age_sec"`
	Checking  bool    `json:"checking"`

	Interfaces []IfaceInfo `json:"interfaces"`
	SelectedIP string      `json:"selected_ip"`

	UptimeSec   int64 `json:"uptime_sec"`
	ConnsTotal  int64 `json:"conns_total"`
	ConnsActive int64 `json:"conns_active"`

	Clients       []ClientJSON `json:"clients"`
	ClientsActive int64        `json:"clients_active"`

	Logs        []LogEntry       `json:"logs"`
	Detected    []ProxyCandidate `json:"detected"`
	SystemProxy string           `json:"system_proxy"`
	UIURL       string           `json:"ui_url"`
	Setup80IP   string           `json:"setup80_ip"`
}

func (a *App) state() stateJSON {
	cfg := a.snapshot()
	ifaces := listInterfaces()
	a.mu.RLock()
	geo := a.geo
	geoAt := a.geoAt
	logs := append([]LogEntry(nil), a.logs...)
	detected := append([]ProxyCandidate(nil), a.detected...)
	sys := a.systemProxy
	socksErr, httpErr := a.socksErr, a.httpErr
	ssErr, vlessErr, subErr := a.ssErr, a.vlessErr, a.subErr
	trojanErr, subTLSErr := a.trojanErr, a.subTLSErr
	prevExit := a.prevExit
	a.mu.RUnlock()

	if len(logs) > 12 {
		logs = logs[len(logs)-12:]
	}
	var age int64
	if !geoAt.IsZero() {
		age = int64(time.Since(geoAt).Seconds())
	}
	st := stateJSON{
		OK:          true,
		Version:     appVersion,
		ConfigPath:  resolveConfigPath(),
		Config:      cfg,
		SocksUp:     a.runningSocks(),
		HTTPUp:      a.runningHTTP(),
		SSUp:        a.runningSS(),
		VLESSUp:     a.runningVLESS(),
		TrojanUp:    a.runningTrojan(),
		SubUp:       a.runningSub(),
		SubTLSUp:    a.runningSubTLS(),
		SocksErr:    socksErr,
		HTTPErr:     httpErr,
		SSErr:       ssErr,
		VLESSErr:    vlessErr,
		TrojanErr:   trojanErr,
		SubErr:      subErr,
		SubTLSErr:   subTLSErr,
		Geo:         geo,
		GeoAgeSec:   age,
		Checking:    a.checking.Load(),
		Interfaces:  ifaces,
		SelectedIP:  pickIP(ifaces, cfg.PreferredIP),
		UptimeSec:   int64(time.Since(a.started).Seconds()),
		ConnsTotal:  a.conns.Load(),
		ConnsActive: a.active.Load(), Logs: logs,
		Detected:    detected,
		SystemProxy: sys,
		UIURL:       a.uiURL(),
		Setup80IP:   a.setup80URL(),
		LogPath:     logPath(),
		PrevExit:    prevExit,
	}
	if a.runningSocks() {
		st.SocksAddr = net.JoinHostPort(st.SelectedIP, strconv.Itoa(cfg.SocksPort))
	}
	if a.runningHTTP() {
		st.HTTPAddr = net.JoinHostPort(st.SelectedIP, strconv.Itoa(cfg.HTTPPort))
	}

	host := st.SelectedIP
	if cfg.BindMode == "loopback" {
		host = "127.0.0.1"
	}
	links := map[string]string{}
	for _, p := range []string{"trojan", "vless", "ss", "socks5", "http"} {
		if l := a.linkFor(p, host); l != "" {
			links[p] = l
		}
	}
	st.Links = links
	st.SubURL = a.subscriptionURL(host)
	st.SubHTTPSURL = a.subscriptionHTTPSURL(host)
	st.CertPath = certPath()
	st.CertInfo = certInfo()
	st.Clients = clientSnapshot()
	for _, c := range st.Clients {
		if c.Active > 0 {
			st.ClientsActive++
		}
	}
	return st
}

// --- UI server --------------------------------------------------------------

func (a *App) startUI() error {
	tryAddrs := []string{"127.0.0.1:0"}
	if uiPortOverride > 0 {
		tryAddrs = []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(uiPortOverride))}
	} else {
		tryAddrs = []string{
			net.JoinHostPort("127.0.0.1", strconv.Itoa(defaultUIPort)),
			"127.0.0.1:0",
		}
	}
	var ln net.Listener
	var err error
	for _, addr := range tryAddrs {
		ln, err = net.Listen("tcp", addr)
		if err == nil {
			break
		}
	}
	if err != nil {
		return err
	}
	a.uiLn = ln

	mux := http.NewServeMux()
	mux.HandleFunc("/", a.handleStatic)
	mux.HandleFunc("/api/state", a.handleState)
	mux.HandleFunc("/api/config", a.guard(a.handleConfig))
	mux.HandleFunc("/api/check", a.guard(a.handleCheck))
	mux.HandleFunc("/api/detect", a.guard(a.handleDetect))
	mux.HandleFunc("/api/firewall", a.guard(a.handleFirewall))
	mux.HandleFunc("/api/quit", a.guard(a.handleQuit))
	mux.HandleFunc("/api/openlog", a.guard(a.handleOpenLog))
	mux.HandleFunc("/api/opencert", a.guard(a.handleOpenCert))
	mux.HandleFunc("/api/trustcert", a.guard(a.handleTrustCert))
	mux.HandleFunc("/api/defender", a.guard(a.handleDefender))
	mux.HandleFunc("/api/hotspot/status", a.guard(a.handleHotspotStatus))
	mux.HandleFunc("/api/hotspot/start", a.guard(a.handleHotspotStart))
	mux.HandleFunc("/api/hotspot/stop", a.guard(a.handleHotspotStop))

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 15 * time.Second}
	a.uiSrv = srv
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (a *App) uiURL() string {
	if a.uiLn == nil {
		return ""
	}
	return "http://" + a.uiLn.Addr().String() + "/"
}

func contentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".html"):
		return "text/html; charset=utf-8"
	case strings.HasSuffix(name, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(name, ".js"):
		return "application/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(name, ".png"):
		return "image/png"
	default:
		return "application/octet-stream"
	}
}

func (a *App) handleStatic(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	if strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	b, err := webFS.ReadFile("web/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType(name))
	w.Header().Set("Cache-Control", "no-store")
	if name == "index.html" || strings.HasSuffix(name, ".js") {
		body := strings.ReplaceAll(string(b), "__TOKEN__", a.token)
		_, _ = io.WriteString(w, body)
		return
	}
	_, _ = w.Write(b)
}

func (a *App) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("X-Token") != a.token {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (a *App) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func (a *App) handleState(w http.ResponseWriter, r *http.Request) {
	a.writeJSON(w, a.state())
}

func (a *App) handleConfig(w http.ResponseWriter, r *http.Request) {
	var incoming Config
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := json.Unmarshal(body, &incoming); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	incoming.normalize()
	a.mu.Lock()
	a.cfg = incoming
	a.mu.Unlock()
	if err := saveConfig(incoming); err != nil {
		a.addLog("warn", "ذخیره تنظیمات ناموفق: "+err.Error())
	}
	a.Apply()
	a.writeJSON(w, a.state())
}

func (a *App) handleCheck(w http.ResponseWriter, r *http.Request) {
	go a.runCheck()
	a.writeJSON(w, map[string]any{"ok": true, "checking": true})
}

func (a *App) handleDetect(w http.ResponseWriter, r *http.Request) {
	cands := detectLocalProxies(a.excludePorts())
	sys := systemProxyFromRegistry()
	a.mu.Lock()
	a.detected = cands
	a.systemProxy = sys
	a.mu.Unlock()
	a.writeJSON(w, map[string]any{"ok": true, "detected": cands, "system_proxy": sys})
}

// handleHotspotStatus reports the Mobile Hotspot state and its connected clients.
func (a *App) handleHotspotStatus(w http.ResponseWriter, r *http.Request) {
	st := hotspotQuery(r.URL.Query().Get("force") == "1")
	if st.Error != "" {
		a.writeJSON(w, map[string]any{"ok": false, "error": st.Error})
		return
	}
	clients := st.Clients
	if clients == nil {
		clients = []hotspotClient{}
	}
	ups := st.Uplinks
	if ups == nil {
		ups = []string{}
	}
	a.writeJSON(w, map[string]any{
		"ok":           true,
		"capability":   st.Capability,
		"state":        st.State,
		"ssid":         st.SSID,
		"pass":         st.Pass,
		"max_clients":  st.MaxClients,
		"client_count": st.ClientCount,
		"clients":      clients,
		"uplink":       st.Uplink,
		"uplinks":      ups,
		"setup_url":    a.hotspotSetupURL(),
		"path":         hotspotPathReport(),
	})
}

// hotspotSetupURL is the address the tablet should open while the hotspot is
// sharing: port 80 when it could be bound, otherwise the subscription port.
func (a *App) hotspotSetupURL() string {
	ip := hotspotIP()
	if ip == "" {
		return ""
	}
	a.setup80Mu.Lock()
	on80 := a.setup80Srv != nil
	a.setup80Mu.Unlock()
	if on80 {
		return "http://" + ip + "/"
	}
	a.mu.RLock()
	sub := a.cfg.SubPort
	a.mu.RUnlock()
	if sub <= 0 {
		sub = 8081
	}
	return fmt.Sprintf("http://%s:%d/setup", ip, sub)
}

// hotspotPathReport probes the shared internet path from the hotspot address,
// cached for 15 s so polling the UI stays cheap.
func hotspotPathReport() hotspotPath {
	hotspotMu.Lock()
	if hotspotPathCache != nil && time.Since(hotspotPathAt) < 15*time.Second {
		p := *hotspotPathCache
		hotspotMu.Unlock()
		return p
	}
	hotspotMu.Unlock()
	p := probeHotspotPath()
	hotspotMu.Lock()
	hotspotPathCache = &p
	hotspotPathAt = time.Now()
	hotspotMu.Unlock()
	return p
}

// handleHotspotStart enables the hotspot with the SSID/password from the request.
func (a *App) handleHotspotStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SSID   string `json:"ssid"`
		Pass   string `json:"pass"`
		Uplink string `json:"uplink"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	req.SSID = strings.TrimSpace(req.SSID)
	if req.SSID == "" || len(req.SSID) > 32 {
		req.SSID = "ShareNet"
	}
	if len(req.Pass) < 8 || len(req.Pass) > 63 {
		req.Pass = randomPassword(12)
	}
	st := hotspotStart(req.SSID, req.Pass, req.Uplink)
	if st.Error != "" {
		a.addLog("error", "هات‌اسپات روشن نشد: "+st.Error)
		a.writeJSON(w, map[string]any{"ok": false, "error": st.Error, "ssid": req.SSID, "pass": req.Pass})
		return
	}
	cfg := a.snapshot()
	cfg.HotspotSSID = req.SSID
	cfg.HotspotPass = req.Pass
	_ = saveConfig(cfg)
	a.addLog("ok", "هات‌اسپات «"+req.SSID+"» روشن شد")
	a.startSetupOn80()
	st2 := hotspotQuery(true)
	clients := st2.Clients
	if clients == nil {
		clients = []hotspotClient{}
	}
	a.writeJSON(w, map[string]any{"ok": true, "ssid": req.SSID, "pass": req.Pass, "state": st2.State, "clients": clients})
}

func (a *App) handleHotspotStop(w http.ResponseWriter, r *http.Request) {
	st := hotspotStop()
	if st.Error != "" {
		a.addLog("warn", "خاموش‌کردن هات‌اسپات: "+st.Error)
		a.writeJSON(w, map[string]any{"ok": false, "error": st.Error})
		return
	}
	a.addLog("ok", "هات‌اسپات خاموش شد")
	a.stopSetupOn80()
	a.writeJSON(w, map[string]any{"ok": true, "state": st.State})
}

func (a *App) handleFirewall(w http.ResponseWriter, r *http.Request) {
	err := addFirewallRule(a.activePorts())
	if err != nil {
		a.addLog("error", err.Error())
		a.writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	a.addLog("ok", "قانون فایروال برای پورت‌های پروکسی اضافه شد")
	a.writeJSON(w, map[string]any{"ok": true})
}

func (a *App) handleQuit(w http.ResponseWriter, r *http.Request) {
	a.writeJSON(w, map[string]any{"ok": true})
	a.addLog("info", "درخواست خروج از رابط کاربری")
	go func() {
		time.Sleep(220 * time.Millisecond)
		a.Shutdown("خروج با دکمهٔ برنامه")
	}()
}

func (a *App) handleOpenLog(w http.ResponseWriter, r *http.Request) {
	p := logPath()
	cmd := exec.Command("cmd", "/c", "start", "", p)
	hideWindow(cmd)
	if err := cmd.Start(); err != nil {
		a.writeJSON(w, map[string]any{"ok": false, "error": err.Error(), "path": p})
		return
	}
	a.writeJSON(w, map[string]any{"ok": true, "path": p})
}

func (a *App) Shutdown(reason string) {
	a.stopServers()
	if a.uiSrv != nil {
		_ = a.uiSrv.Close()
	}
	markCleanExit(reason)
	a.closeQuit()
	time.Sleep(120 * time.Millisecond)
	os.Exit(0)
}
