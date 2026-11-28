package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"strings"
	"time"
)

// Apple devices (iPad/iPhone) and Windows/Android can pick up the proxy
// automatically from a PAC file or an Apple configuration profile. Both are
// served from the subscription server so the user only has to open one link
// on the device. /setup is a human-readable page with the QR codes so an
// iPad can scan them from its own screen without typing anything.

func (a *App) handlePAC(w http.ResponseWriter, r *http.Request) {
	cfg := a.snapshot()
	host := a.linkHost(r)
	proxy := "PROXY " + net.JoinHostPort(host, fmt.Sprint(cfg.HTTPPort))
	var b strings.Builder
	b.WriteString("// ShareNet PAC — all traffic through this computer's HTTP proxy\n")
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  if (isPlainHostName(host) || shExpMatch(host, \"*.local\")) return \"DIRECT\";\n")
	b.WriteString("  if (isInNet(host, \"127.0.0.0\", \"255.0.0.0\") || isInNet(host, \"10.0.0.0\", \"255.0.0.0\") ||\n")
	b.WriteString("      isInNet(host, \"172.16.0.0\", \"255.240.0.0\") || isInNet(host, \"192.168.0.0\", \"255.255.0.0\")) return \"DIRECT\";\n")
	b.WriteString("  return \"" + proxy + "\";\n}\n")
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
}

// handleMobileConfig generates an Apple configuration profile that installs
// the HTTP proxy globally (all Wi‑Fi networks) on an iPad/iPhone.
func (a *App) handleMobileConfig(w http.ResponseWriter, r *http.Request) {
	cfg := a.snapshot()
	host := a.linkHost(r)
	proxy := map[string]any{
		"PayloadType":        "com.apple.proxy.managed",
		"PayloadVersion":     1,
		"PayloadIdentifier":  "com.sharenet.proxy",
		"PayloadUUID":        "6B1C2A3D-0F1E-4A2B-9C3D-5E6F70819283",
		"PayloadEnabled":     true,
		"PayloadDisplayName": "ShareNet HTTP Proxy",
		"HTTPEnable":         1,
		"HTTPPort":           cfg.HTTPPort,
		"HTTPProxy":          host,
		"HTTPSEnable":        1,
		"HTTPSPort":          cfg.HTTPPort,
		"HTTPSProxy":         host,
	}
	if cfg.AuthEnabled && cfg.Username != "" {
		proxy["HTTPUser"] = cfg.Username
		proxy["HTTPPassword"] = cfg.Password
		proxy["HTTPSUser"] = cfg.Username
		proxy["HTTPSPassword"] = cfg.Password
	}
	profile := map[string]any{
		"PayloadContent":           []any{proxy},
		"PayloadDisplayName":       "ShareNet — پروکسی این کامپیوتر",
		"PayloadDescription":       "ترافیک این دستگاه را از پروکسی (VPN) کامپیوتر عبور می‌دهد.",
		"PayloadIdentifier":        "com.sharenet.profile",
		"PayloadOrganization":      "ShareNet",
		"PayloadRemovalDisallowed": false,
		"PayloadScope":             "User",
		"PayloadType":              "Configuration",
		"PayloadUUID":              "5A1B2C3D-4E5F-4061-8273-8495A6B7C8D9",
		"PayloadVersion":           1,
	}
	b, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="ShareNet.mobileconfig"`)
	_, _ = w.Write(b)
}

func (a *App) addSetupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/pac", a.handlePAC)
	mux.HandleFunc("/mobileconfig", a.handleMobileConfig)
	mux.HandleFunc("/setup", a.handleSetup)
	mux.HandleFunc("/qr", a.handleQR)
	mux.HandleFunc("/", a.handleSetup)
}

// startSetupOn80 serves the setup page on plain port 80 bound to the hotspot
// address, so a freshly connected tablet only needs to type "192.168.137.1" with
// no port number. It is best-effort: if port 80 is taken nothing changes.
func (a *App) startSetupOn80() {
	go func() {
		// The ICS adapter appears a moment after tethering starts, so retry.
		for i := 0; i < 30; i++ {
			if a.tryBindSetup80() {
				return
			}
			time.Sleep(time.Second)
		}
	}()
}

// tryBindSetup80 makes one attempt and reports whether the listener is live.
func (a *App) tryBindSetup80() bool {
	ip := hotspotIP()
	if ip == "" {
		return false
	}
	a.setup80Mu.Lock()
	defer a.setup80Mu.Unlock()
	if a.setup80Srv != nil {
		return true
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "80"))
	if err != nil {
		return false
	}
	mux := http.NewServeMux()
	a.addSetupRoutes(mux)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 20 * time.Second}
	a.setup80Srv = srv
	a.setup80IP = ip
	go func() { _ = srv.Serve(ln) }()
	a.addLog("ok", "صفحهٔ اتصال دستگاه روی http://"+ip+" فعال شد (بدون شمارهٔ پورت)")
	return true
}

// setup80URL reports the LAN URL served on port 80 while the hotspot is up.
func (a *App) setup80URL() string {
	a.setup80Mu.Lock()
	defer a.setup80Mu.Unlock()
	if a.setup80IP == "" {
		return ""
	}
	return "http://" + a.setup80IP + "/"
}

func (a *App) stopSetupOn80() {
	a.setup80Mu.Lock()
	defer a.setup80Mu.Unlock()
	if a.setup80Srv != nil {
		_ = a.setup80Srv.Close()
		a.setup80Srv = nil
		a.setup80IP = ""
	}
}

var setupTmpl = template.Must(template.New("setup").Parse(`<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ShareNet — اتصال این دستگاه</title>
<style>
body{margin:0;background:#070a0e;color:#e7eef7;font-family:Tahoma,"Segoe UI",sans-serif;padding:18px;line-height:1.9}
h1{font-size:20px;margin:0 0 6px}.h{font-size:18px;font-weight:700;margin:22px 0 8px;color:#2fe0b0}
.card{background:#101822;border:1px solid #1b2733;border-radius:14px;padding:14px;margin:10px 0}
.qr{background:#fff;padding:8px;border-radius:10px;display:inline-block;margin:8px 0}
.qr img{display:block;width:190px;height:190px}
code{direction:ltr;display:inline-block;background:#0c131b;border:1px solid #24333f;border-radius:8px;padding:6px 10px;font-size:12px;max-width:100%;word-break:break-all}
.muted{color:#8698ab;font-size:13px}
a.btn{display:inline-block;background:#2fe0b0;color:#06231c;font-weight:700;border-radius:10px;padding:10px 16px;text-decoration:none;margin:6px 4px 6px 0}
.ok{color:#2fe0b0}.bad{color:#ff6b6b}
</style></head><body>
<h1>ShareNet</h1>
<div class="muted">این صفحه را روی همان دستگاهی باز کنید که می‌خواهید وصل شود.</div>

<div class="card" style="border-color:#fbbf24;background:rgba(251,191,36,.07)">
<b style="color:#fbbf24">وصل‌شدن به Wi‑Fi کافی نیست.</b>
این برنامه یک <b>پروکسی</b> است، نه یک مودم؛ پس روی دستگاه باید یک بار پروکسی تنظیم شود.
تا وقتی این کار انجام نشود، شبکه وصل است ولی هیچ سایتی باز نمی‌شود.
سریع‌ترین راه: بخش ۲ را انجام دهید (نصب پروفایل). بعد از آن Safari و بقیهٔ برنامه‌ها خودکار کار می‌کنند.
<div class="muted" style="margin-top:6px">وقتی از پروکسی استفاده می‌کنید، دستگاه حتی به DNS درست هم نیاز ندارد؛ نام سایت‌ها روی همین کامپیوتر حل می‌شود.</div>
</div>

<div class="h">۱) آیا این دستگاه به برنامه می‌رسد؟</div>
<div class="card" id="probe">در حال بررسی…</div>

<div class="h">۲) تنظیم خودکار پروکسی (آی‌پد / آیفون)</div>
<div class="card">اگر این صفحه را در Safari روی آی‌پد باز کرده‌اید، دکمهٔ زیر را بزنید، سپس Settings ← Profile Downloaded ← Install.
ترافیک همهٔ برنامه‌ها از پروکسی این کامپیوتر می‌گذرد.<br>
<a class="btn" href="./mobileconfig">نصب پروفایل پروکسی</a>
<div class="muted">در ویندوز: Settings ← Network &amp; Internet ← Proxy ← «Use setup script» و آدرس <code>{{.PAC}}</code></div>
</div>

<div class="h">۳) یا با برنامهٔ v2rayNG / Hiddify / Streisand</div>
<div class="card">لینک سابسکریپشن (همهٔ پروتکل‌ها یک‌جا):<br><code>{{.SubHTTPS}}</code><br><span class="muted">اگر گواهی رد شد، این نسخه: <code>{{.SubHTTP}}</code></span>
<div class="qr"><img src="./qr?kind=trojan" alt="Trojan QR"></div><div class="muted">Trojan (TLS) — در کلاینت «allow insecure» را روشن کنید</div>
<div class="qr"><img src="./qr?kind=vless" alt="VLESS QR"></div><div class="muted">VLESS</div>
<div class="qr"><img src="./qr?kind=ss" alt="SS QR"></div><div class="muted">Shadowsocks</div>
</div>

<div class="h">۴) دستی: پروکسی SOCKS5 / HTTP</div>
<div class="card"><code>{{.Socks}}</code><br><code>{{.HTTP}}</code></div>

<script>
fetch('/setup?probe=1').then(function(r){return r.json()}).then(function(j){
  var el=document.getElementById('probe');
  if(j.reachable){el.innerHTML='<span class="ok">✔ این دستگاه به برنامه می‌رسد.</span> IP شما از دید برنامه: <code>'+j.ip+'</code> — حالا در پنجرهٔ برنامه، کارت «دستگاه‌های متصل» را ببینید؛ باید همین IP آنجا باشد.';}
  else{el.innerHTML='<span class="bad">✖ این دستگاه به برنامه نمی‌رسد.</span>';}
}).catch(function(){document.getElementById('probe').innerHTML='<span class="bad">✖ خطا در بررسی.</span>';});
</script>
</body></html>`))

func (a *App) handleSetup(w http.ResponseWriter, r *http.Request) {
	cfg := a.snapshot()
	host := a.linkHost(r)
	if r.URL.Query().Get("probe") == "1" {
		a.writeJSON(w, map[string]any{"reachable": true, "ip": clientIP(r.RemoteAddr)})
		return
	}
	data := struct {
		PAC, SubHTTPS, SubHTTP, Socks, HTTP string
	}{
		PAC:      fmt.Sprintf("http://%s:%d/pac", host, cfg.SubPort),
		SubHTTPS: a.subscriptionHTTPSURL(host),
		SubHTTP:  a.subscriptionURL(host),
		Socks:    net.JoinHostPort(host, fmt.Sprint(cfg.SocksPort)),
		HTTP:     net.JoinHostPort(host, fmt.Sprint(cfg.HTTPPort)),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = setupTmpl.Execute(w, data)
}

// handleQR serves the share link of one protocol as a PNG QR code.
func (a *App) handleQR(w http.ResponseWriter, r *http.Request) {
	host := a.linkHost(r)
	kind := r.URL.Query().Get("kind")
	link := a.linkFor(kind, host)
	if link == "" {
		http.NotFound(w, r)
		return
	}
	uri := qrDataURI(link)
	if uri == "" {
		http.Error(w, "too long", 500)
		return
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, "data:image/png;base64,"))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}
