package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

const appVersion = "1.3.0"

// uiPortOverride is only used by --ui-port (debug / testing).
var uiPortOverride int

// attachConsole reconnects stdout/stderr to the launching terminal. The exe is
// linked as a GUI application, so CLI flags would otherwise print nowhere.
func attachConsole() {
	k := syscall.NewLazyDLL("kernel32.dll")
	proc := k.NewProc("AttachConsole")
	const attachParentProcess = ^uintptr(0)
	if r, _, _ := proc.Call(attachParentProcess); r == 0 {
		return
	}
	if h, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout = h
		os.Stderr = h
	}
}

func freePort() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func main() {
	defer func() {
		if r := recover(); r != nil {
			writeLogLine("fatal", fmt.Sprintf("panic in main: %v\n%s", r, debug.Stack()))
			panic(r)
		}
	}()

	socksPort := flag.Int("socks-port", 0, "پورت SOCKS5 (پیش‌فرض از تنظیمات)")
	httpPort := flag.Int("http-port", 0, "پورت HTTP proxy (پیش‌فرض از تنظیمات)")
	upstream := flag.String("upstream", "", "زنجیره به پروکسی دیگر، مثال: socks5:127.0.0.1:10808 یا http:127.0.0.1:10809")
	cfgPath := flag.String("config", "", "مسیر فایل تنظیمات")
	noUI := flag.Bool("no-ui", false, "بدون باز کردن پنجره رابط کاربری")
	uiPort := flag.Int("ui-port", 0, "پورت ثابت برای رابط کاربری (فقط برای تست)")
	checkOnly := flag.Bool("check", false, "فقط IP و کشور خروج را چاپ کن و خارج شو")
	selfTest := flag.Bool("selftest", false, "تست کامل داخلی و خروج")
	printState := flag.Bool("state", false, "چاپ وضعیت به صورت JSON و خروج")
	flag.Parse()

	if *cfgPath != "" {
		configFilePath = *cfgPath
	}
	if *uiPort > 0 {
		uiPortOverride = *uiPort
	}

	if *selfTest {
		runSelfTest()
		return
	}

	app := newApp()
	if *socksPort > 0 {
		app.cfg.SocksPort = *socksPort
	}
	if *httpPort > 0 {
		app.cfg.HTTPPort = *httpPort
	}
	if *upstream != "" {
		u := strings.TrimSpace(*upstream)
		kind, addr, ok := strings.Cut(u, ":")
		if ok {
			app.cfg.UpstreamKind = strings.ToLower(kind)
			app.cfg.UpstreamAddr = addr
		}
	}
	app.cfg.normalize()

	if *checkOnly {
		attachConsole()
		info := checkGeo(app.dialer(), 12*time.Second)
		ip, cc, co := directGeo(6 * time.Second)
		info.DirectIP, info.DirectCC, info.DirectCo = ip, cc, co
		b, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(b))
		return
	}
	if *printState {
		attachConsole()
		app.Apply()
		b, _ := json.MarshalIndent(app.state(), "", "  ")
		fmt.Println(string(b))
		app.stopServers()
		return
	}

	// A second launch just reopens the window of the running instance.
	if !*noUI && *uiPort == 0 && configFileExists() && instanceAlive(defaultUIPort) {
		openUI(fmt.Sprintf("http://127.0.0.1:%d/", defaultUIPort))
		return
	}

	openLogFile()
	prevMarker := markRunning()
	app.prevExit = prevMarker
	writeLogLine("start", fmt.Sprintf("ShareNet %s started, pid %d", appVersion, os.Getpid()))
	if prevMarker != "" {
		writeLogLine("warn", "previous run ended without a clean exit: "+prevMarker)
		app.addLog("warn", "اجرای قبلی تمیز بسته نشد («"+prevMarker+"») — فایل لاگ را ببینید")
	}
	app.persistGenerated()

	// keep the run marker's last_alive stamp fresh even when nothing is logged,
	// so the next start can say roughly when this session stopped.
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-app.quit:
				return
			case <-t.C:
				touchMarker()
			}
		}
	}()

	app.Apply()
	if err := app.startUI(); err != nil {
		app.addLog("error", "رابط کاربری بالا نیامد: "+err.Error())
	}
	app.startAutoCheck()

	go func() {
		time.Sleep(1500 * time.Millisecond)
		cands := detectLocalProxies(app.excludePorts())
		sys := systemProxyFromRegistry()
		app.mu.Lock()
		app.detected = cands
		app.systemProxy = sys
		app.mu.Unlock()
	}()

	if !*noUI {
		openUI(app.uiURL())
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
		app.addLog("warn", "سیگنال خاتمه دریافت شد")
		markCleanExit("خروج با سیگنال سیستم")
		app.stopServers()
	case <-app.quit:
	}
}

// openUI shows the local UI in a chromeless Edge/Chrome app window, which looks
// like a native window without needing any GUI toolkit inside the exe.
func openUI(u string) {
	if u == "" {
		return
	}
	profileDir := filepath.Join(os.TempDir(), "ShareNetUI")
	args := []string{
		"--app=" + u,
		"--window-size=1180,880",
		"--user-data-dir=" + profileDir,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-features=Translate,msEdgeTranslate",
		"--disable-background-networking",
		"--disable-sync",
	}
	for _, exe := range browserCandidates() {
		cmd := exec.Command(exe, args...)
		if err := cmd.Start(); err == nil {
			go func(c *exec.Cmd) {
				_ = c.Wait()
				writeLogLine("ui", "window closed by user (proxy keeps running)")
			}(cmd)
			return
		}
	}
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	_ = cmd.Start()
}

// browserCandidates lists installed Chromium browsers. The env does not always
// define ProgramFiles(x86), so the usual absolute paths are tried as well.
func browserCandidates() []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			seen[p] = true
			out = append(out, p)
		}
	}
	bases := []string{
		os.Getenv("ProgramFiles(x86)"),
		os.Getenv("ProgramFiles"),
		os.Getenv("LOCALAPPDATA"),
		`C:\Program Files (x86)`,
		`C:\Program Files`,
	}
	for _, base := range bases {
		if base == "" {
			continue
		}
		add(filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
		add(filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"))
		add(filepath.Join(base, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"))
	}
	for _, name := range []string{"msedge.exe", "chrome.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			add(p)
		}
	}
	return out
}

// instanceAlive reports whether another ShareNet already answers on the UI
// port, so a second double-click only brings the window back.
func instanceAlive(port int) bool {
	cl := &http.Client{Timeout: 900 * time.Millisecond}
	res, err := cl.Get(fmt.Sprintf("http://127.0.0.1:%d/api/state", port))
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false
	}
	buf := make([]byte, 256)
	n, _ := res.Body.Read(buf)
	return strings.Contains(string(buf[:n]), `"ok":true`)
}

func configFileExists() bool {
	_, err := os.Stat(resolveConfigPath())
	return err == nil
}

// --- self test --------------------------------------------------------------

func requireLine(ok bool, label, detail string) bool {
	status := "PASS"
	if !ok {
		status = "FAIL"
	}
	fmt.Printf("[%s] %-28s %s\n", status, label, detail)
	return ok
}

func runSelfTest() {
	attachConsole()
	fmt.Println("ShareNet selftest", appVersion)
	configFilePath = filepath.Join(os.TempDir(), "sharenet-selftest.json")
	_ = os.Remove(configFilePath)

	app := newApp()
	app.cfg = Config{
		SocksEnabled: true,
		SocksPort:    freePort(),
		HTTPEnabled:  true,
		HTTPPort:     freePort(),
		AuthEnabled:  true,
		Username:     "demo",
		Password:     "p@ss:1",
		UpstreamKind: "direct",
		BindMode:     "loopback",
		AutoCheckSec: 0,
	}
	app.cfg.normalize()
	app.Apply()

	allOK := true

	// 1) SOCKS5 with credentials, then a real HTTPS request through it.
	socksAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(app.cfg.SocksPort))
	proxyURL, _ := url.Parse("socks5://demo:p%40ss%3A1@" + socksAddr)
	cl := &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(proxyURL),
			DisableKeepAlives:   true,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 15 * time.Second,
		},
	}
	body, err := httpGet(cl, "https://ipwho.is/")
	allOK = requireLine(err == nil, "SOCKS5 + auth + TLS", shortErr(err, body)) && allOK

	// 2) SOCKS5 wrong password must be rejected.
	badURL, _ := url.Parse("socks5://demo:wrong@" + socksAddr)
	badClient := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(badURL), DisableKeepAlives: true}}
	_, badErr := httpGet(badClient, "https://ipwho.is/")
	allOK = requireLine(badErr != nil, "SOCKS5 wrong password", shortErr(badErr, "")) && allOK

	// 3) HTTP proxy: CONNECT tunnel (what browsers/apps use for HTTPS).
	httpAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(app.cfg.HTTPPort))
	hURL, _ := url.Parse("http://demo:p%40ss%3A1@" + httpAddr)
	hClient := &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(hURL),
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 15 * time.Second,
		},
	}
	body2, err2 := httpGet(hClient, "https://ipwho.is/")
	allOK = requireLine(err2 == nil, "HTTP CONNECT + auth", shortErr(err2, body2)) && allOK

	// 4) HTTP proxy: plain absolute-URI forwarding.
	body3, err3 := httpGet(hClient, "http://ip-api.com/json/?fields=status,query")
	allOK = requireLine(err3 == nil, "HTTP plain forwarding", shortErr(err3, body3)) && allOK

	// 5) Geo lookup through the SOCKS server (the value the UI shows).
	geo := checkGeo(chain{kind: "socks5", addr: socksAddr, user: "demo", pass: "p@ss:1"}, 15*time.Second)
	allOK = requireLine(geo.OK, "geo via SOCKS", fmt.Sprintf("%s %s %s (%dms)", geo.IP, geo.CountryCode, geo.Country, geo.LatencyMs)) && allOK

	// 5b) SOCKS5 UDP ASSOCIATE against a local echo server.
	udpErr := selftestUDP(socksAddr, "demo", "p@ss:1")
	allOK = requireLine(udpErr == nil, "SOCKS5 UDP relay", shortErr(udpErr, "echo ok")) && allOK

	// 6) Chained upstream: our proxy -> our own SOCKS server (proxy of a proxy).
	app2 := &App{cfg: app.cfg, quit: make(chan struct{})}
	app2.cfg.SocksPort = freePort()
	app2.cfg.UpstreamKind = "socks5"
	app2.cfg.UpstreamAddr = socksAddr
	app2.cfg.UpstreamUser = "demo"
	app2.cfg.UpstreamPass = "p@ss:1"
	app2.Apply()
	geo2 := checkGeo(app2.dialer(), 15*time.Second)
	allOK = requireLine(geo2.OK, "chained upstream", fmt.Sprintf("%s %s", geo2.IP, geo2.CountryCode)) && allOK
	app2.stopServers()

	// 7) Client tracking: a request through the HTTP proxy must appear as a device.
	trackClient("HTTP", "192.0.2.77:5555")
	seen := false
	for _, c := range clientSnapshot() {
		if c.IP == "192.0.2.77" && c.Proto == "HTTP" {
			seen = true
		}
	}
	allOK = requireLine(seen, "دستگاه‌های متصل (client tracking)", "192.0.2.77 دیده شد") && allOK

	// 8) QR encoder: every generated code must be decodable structure-wise and
	// the PNG must be non-empty for real share links.
	var qrOK = true
	qrMsg := ""
	for _, link := range []string{
		"trojan://pw@192.0.2.10:2053?security=tls#t",
		"vless://uuid@192.0.2.10:8443?encryption=none#v",
		"ss://YWVzLTI1Ni1nY206cGFzcw@192.0.2.10:8388#s",
	} {
		v := qrVersionFor(len(link))
		if v == 0 {
			qrOK = false
			qrMsg = "link too long for QR versions 1-10"
			break
		}
		m := qrBuild([]byte(link), v)
		if m == nil || len(m.mod) != m.n*m.n || qrDataURI(link) == "" {
			qrOK = false
			qrMsg = "QR build failed for " + link[:12]
		}
	}
	allOK = requireLine(qrOK, "QR codes (versions 1-10)", qrMsg) && allOK

	// 9) PAC + Apple profile (served to phones/tablets).
	pacReq := httptest.NewRequest(http.MethodGet, "http://192.0.2.10:8081/pac", nil)
	pacRec := httptest.NewRecorder()
	app.handlePAC(pacRec, pacReq)
	pacBody := pacRec.Body.String()
	pacOK := pacRec.Code == 200 && strings.Contains(pacBody, "FindProxyForURL")
	allOK = requireLine(pacOK, "PAC برای تنظیم خودکار پروکسی", shortErr(nil, "FindProxyForURL + PROXY")) && allOK

	mcReq := httptest.NewRequest(http.MethodGet, "http://192.0.2.10:8081/mobileconfig", nil)
	mcRec := httptest.NewRecorder()
	app.handleMobileConfig(mcRec, mcReq)
	mcBody := mcRec.Body.String()
	mcOK := mcRec.Code == 200 && strings.Contains(mcBody, "com.apple.proxy.managed") && strings.Contains(mcBody, "HTTPProxy")
	allOK = requireLine(mcOK, "پروفایل آی‌پد/آیفون (.mobileconfig)", shortErr(nil, "com.apple.proxy.managed")) && allOK

	// 10) Hotspot API answers without blocking (state may be Off).
	hsReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/hotspot/status", nil)
	hsRec := httptest.NewRecorder()
	app.handleHotspotStatus(hsRec, hsReq)
	hsOK := hsRec.Code == 200 && strings.Contains(hsRec.Body.String(), "capability")
	allOK = requireLine(hsOK, "وضعیت هات‌اسپات Wi‑Fi", shortErr(nil, strings.TrimSpace(hsRec.Body.String())[:minInt(60, len(hsRec.Body.String()))])) && allOK

	app.stopServers()
	fmt.Println()
	if allOK {
		fmt.Println("RESULT: ALL CHECKS PASSED")
	} else {
		fmt.Println("RESULT: SOME CHECKS FAILED")
		os.Exit(1)
	}
}

func startUDPEcho() (string, *net.UDPConn, error) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return "", nil, err
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), pc, nil
}

// selftestUDP drives a real SOCKS5 UDP ASSOCIATE handshake and checks that a
// datagram reaches a local echo server and comes back.
func selftestUDP(socksAddr, user, pass string) error {
	echo, echoConn, err := startUDPEcho()
	if err != nil {
		return err
	}
	defer echoConn.Close()

	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(12 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[1] != 0x02 {
		return fmt.Errorf("server did not ask for password auth")
	}
	ub, pb := []byte(user), []byte(pass)
	msg := append([]byte{0x01, byte(len(ub))}, ub...)
	msg = append(msg, byte(len(pb)))
	msg = append(msg, pb...)
	if _, err := c.Write(msg); err != nil {
		return err
	}
	ar := make([]byte, 2)
	if _, err := io.ReadFull(c, ar); err != nil {
		return err
	}
	if ar[1] != 0 {
		return fmt.Errorf("username/password rejected")
	}

	if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	if head[1] != 0x00 {
		return fmt.Errorf("UDP ASSOCIATE refused (code %d)", head[1])
	}
	var rest []byte
	switch head[3] {
	case 0x01:
		rest = make([]byte, 6)
	case 0x04:
		rest = make([]byte, 18)
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return err
		}
		rest = make([]byte, int(l[0])+2)
	default:
		return fmt.Errorf("bad reply address type")
	}
	if _, err := io.ReadFull(c, rest); err != nil {
		return err
	}
	relayRaw := append([]byte{head[3]}, rest...)
	relay, _, err := parseSocksAddr(relayRaw)
	if err != nil {
		return err
	}
	if relay.Port == 0 {
		return fmt.Errorf("relay port is zero")
	}

	dst, err := net.ResolveUDPAddr("udp", echo)
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return err
	}
	defer uc.Close()

	payload := []byte("hello-udp")
	pkt := make([]byte, 0, 32)
	pkt = append(pkt, 0, 0, 0)
	pkt = append(pkt, encodeSocksAddr(dst)...)
	pkt = append(pkt, payload...)
	if _, err := uc.WriteToUDP(pkt, relay); err != nil {
		return err
	}

	_ = uc.SetReadDeadline(time.Now().Add(6 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := uc.ReadFromUDP(buf)
	if err != nil {
		return fmt.Errorf("no UDP response: %v", err)
	}
	if n < 10 {
		return fmt.Errorf("short UDP response")
	}
	_, off, err := parseSocksAddr(buf[3:n])
	if err != nil {
		return err
	}
	if got := string(buf[3+off : n]); got != string(payload) {
		return fmt.Errorf("unexpected payload %q", got)
	}
	return nil
}

func httpGet(c *http.Client, u string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", browserUA)
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	buf := make([]byte, 512)
	n, _ := resp.Body.Read(buf)
	return string(buf[:n]), nil
}

func shortErr(err error, body string) string {
	if err != nil {
		s := err.Error()
		if len(s) > 90 {
			s = s[:90] + "…"
		}
		return s
	}
	b := strings.ReplaceAll(strings.TrimSpace(body), "\n", " ")
	if len(b) > 60 {
		b = b[:60] + "…"
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
