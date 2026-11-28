package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Windows Mobile Hotspot (Wi-Fi Direct) is driven from PowerShell through the
// WinRT NetworkOperatorTetheringManager API, so the app stays a single EXE with
// no extra binaries. The same API reports the hotspot state and its clients.

type hotspotStatus struct {
	OK          bool            `json:"ok"`
	Error       string          `json:"error"`
	Capability  string          `json:"capability"`
	State       string          `json:"state"`
	SSID        string          `json:"ssid"`
	Pass        string          `json:"pass"`
	MaxClients  int             `json:"max_clients"`
	ClientCount int             `json:"client_count"`
	Clients     []hotspotClient `json:"clients"`
	Uplink      string          `json:"uplink"`
	Uplinks     []string        `json:"uplinks"`
	At          time.Time       `json:"at"`
}

type hotspotClient struct {
	MAC   string   `json:"mac"`
	Names []string `json:"names"`
}

// hotspotPath is the result of probing the internet path from the hotspot
// subnet's own address, i.e. exactly what a connected tablet experiences.
type hotspotPath struct {
	HotspotIP string `json:"hotspot_ip"`
	TCP       bool   `json:"tcp"`
	TCPError  string `json:"tcp_error"`
	DNS       bool   `json:"dns"`
	DNSError  string `json:"dns_error"`
	LatencyMs int64  `json:"latency_ms"`
}

// hotspotIP returns the IPv4 address Windows assigned to the hotspot adapter
// (usually 192.168.137.1) by looking for the ICS subnet.
func hotspotIP() string {
	for _, i := range listInterfaces() {
		if strings.HasPrefix(i.IP, "192.168.137.") {
			return i.IP
		}
	}
	// Fall back to any address on an adapter named like the AP.
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		name := strings.ToLower(ifc.Name)
		if !strings.Contains(name, "wi-fi 2") && !strings.Contains(name, "local area connection*") {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if v4 := n.IP.To4(); v4 != nil && isPrivateIPv4(v4) {
					return v4.String()
				}
			}
		}
	}
	return ""
}

// probeHotspotPath checks what a tablet on the hotspot actually needs:
//
//   - DNS: this machine can resolve public names (the proxy relies on it).
//   - TCP: a connection made from the hotspot address reaches the internet.
//
// The tablet itself needs neither when it uses the proxy: an HTTP proxy gets a
// host name and resolves it here.
func probeHotspotPath() hotspotPath {
	res := hotspotPath{HotspotIP: hotspotIP()}
	if res.HotspotIP == "" {
		res.TCPError = "no hotspot interface"
		res.DNSError = "no hotspot interface"
		return res
	}
	addrs, lerr := net.LookupIP("www.example.com")
	if lerr != nil || len(addrs) == 0 {
		res.DNSError = "system DNS: " + errText(lerr)
	} else {
		res.DNS = true
	}
	if !res.DNS {
		res.TCPError = "no address to dial"
		return res
	}
	start := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(res.HotspotIP)}}
	c, err := d.Dial("tcp", net.JoinHostPort(addrs[0].String(), "443"))
	if err != nil {
		res.TCPError = err.Error()
		return res
	}
	res.TCP = true
	res.LatencyMs = time.Since(start).Milliseconds()
	_ = c.Close()
	return res
}

func errText(err error) string {
	if err == nil {
		return "no answer"
	}
	return err.Error()
}

// dnsAQuery sends a minimal A query to server, bound to the given source IP.
func dnsAQuery(server, srcIP string) (bool, string) {
	d := net.Dialer{Timeout: 5 * time.Second}
	if srcIP != "" {
		d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(srcIP)}
	}
	c, err := d.Dial("udp", server)
	if err != nil {
		return false, err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(dnsQueryA("www.example.com")); err != nil {
		return false, err.Error()
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return false, err.Error()
	}
	if n < 12 {
		return false, "short DNS reply"
	}
	if buf[3]&0x0f != 0 {
		return false, "DNS refused (rcode " + strconv.Itoa(int(buf[3]&0x0f)) + ")"
	}
	return true, ""
}

// dnsQueryA builds a minimal recursive A query.
func dnsQueryA(name string) []byte {
	b := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, part := range strings.Split(name, ".") {
		if len(part) == 0 || len(part) > 63 {
			continue
		}
		b = append(b, byte(len(part)))
		b = append(b, part...)
	}
	b = append(b, 0x00)
	b = append(b, 0x00, 0x01) // A
	b = append(b, 0x00, 0x01) // IN
	return b
}

var (
	hotspotMu        sync.Mutex
	hotspotCache     *hotspotStatus
	hotspotPathCache *hotspotPath
	hotspotPathAt    time.Time
)

// tetherInit is the shared prologue: load WinRT types, pick the internet
// connection profile and build the tethering manager.
const tetherInit = `
$ErrorActionPreference = 'Stop'
try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime
  $null = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
  $null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
  $asTaskOp = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation' + [char]96 + '1' })[0]
  $asTaskAct = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
  function AwaitOp($op, $type) { $t = $asTaskOp.MakeGenericMethod($type).Invoke($null, @($op)); $t.Wait(-1) | Out-Null; $t.Result }
  function AwaitAct($op) { $t = $asTaskAct.Invoke($null, @($op)); $t.Wait(-1) | Out-Null }
  $profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
  if ($null -eq $profile) { throw 'no-internet-profile' }
  $mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
} catch {
  @{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
  exit 0
}
`

func runTetherScript(body string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "sharenet-hotspot-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "hotspot.ps1")
	if err := os.WriteFile(p, []byte(tetherInit+body), 0o600); err != nil {
		return nil, err
	}
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", p)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return out, nil
}

func parseTetherJSON(out []byte) (*hotspotStatus, error) {
	s := string(out)
	// The script prints one JSON object; PowerShell may wrap it in CLIXML noise
	// when NonInteractive is used, so take the last line that looks like JSON.
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			var st hotspotStatus
			if err := json.Unmarshal([]byte(line), &st); err == nil {
				return &st, nil
			}
		}
	}
	return nil, fmt.Errorf("unexpected script output: %s", strings.TrimSpace(s))
}

// hotspotQuery returns the current hotspot state, cached for a few seconds so
// the UI can poll it cheaply.
func hotspotQuery(force bool) *hotspotStatus {
	hotspotMu.Lock()
	if !force && hotspotCache != nil && time.Since(hotspotCache.At) < 4*time.Second {
		st := *hotspotCache
		hotspotMu.Unlock()
		return &st
	}
	hotspotMu.Unlock()

	out, err := runTetherScript(`
$cap = 'unknown'
try { $cap = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::GetTetheringCapabilityFromConnectionProfile($profile).ToString() } catch { $cap = 'unknown: ' + $_.Exception.Message }
$state = 'unknown'
try { $state = $mgr.TetheringOperationalState.ToString() } catch { }
$ssid = ''
$pass = ''
try { $ap = $mgr.GetCurrentAccessPointConfiguration(); if ($ap) { $ssid = $ap.Ssid; $pass = $ap.Passphrase } } catch { }
$clients = @()
try {
  foreach ($c in $mgr.GetTetheringClients()) {
    $names = @()
    foreach ($h in $c.HostNames) { if ($h -and $h.DisplayName) { $names += $h.DisplayName } elseif ($h) { $names += [string]$h } }
    $clients += @{ mac = $c.MacAddress; names = $names }
  }
} catch { }
$max = 0; $cnt = 0
try { $max = $mgr.MaxClientCount } catch { }
try { $cnt = $mgr.ClientCount } catch { }
# Which connection is being shared, and which ones could be shared instead.
$uplink = ''
try { if ($profile) { $uplink = $profile.ProfileName } } catch { }
$uplinks = @()
try {
  foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
    $lvl = 'None'
    try { $lvl = $p.GetNetworkConnectivityLevel().ToString() } catch { }
    if ($lvl -eq 'InternetAccess' -and $p.ProfileName) { $uplinks += $p.ProfileName }
  }
} catch { }
@{ ok = $true; capability = $cap; state = $state; ssid = $ssid; pass = $pass; clients = $clients; max_clients = $max; client_count = $cnt; uplink = $uplink; uplinks = $uplinks } | ConvertTo-Json -Compress -Depth 5
`)
	st := &hotspotStatus{At: time.Now()}
	if err != nil {
		st.Error = err.Error()
	} else if parsed, err2 := parseTetherJSON(out); err2 == nil {
		st = parsed
	} else {
		st.Error = err2.Error()
	}
	hotspotMu.Lock()
	hotspotCache = st
	hotspotMu.Unlock()
	return st
}

// hotspotStart configures the SSID/password and starts sharing an internet
// connection. When uplink is non-empty the matching connection profile is
// shared instead of the default one (VPN adapters often cannot be shared).
func hotspotStart(ssid, pass, uplink string) *hotspotStatus {
	pick := ""
	if strings.TrimSpace(uplink) != "" {
		pick = fmt.Sprintf(`
$want = '%s'
$chosen = $null
try {
  foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
    if ($p.ProfileName -eq $want) { $chosen = $p; break }
  }
} catch { }
if ($chosen) {
  $profile = $chosen
  $mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
}
`, psEscape(uplink))
	}
	body := fmt.Sprintf(`%s
$cap = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::GetTetheringCapabilityFromConnectionProfile($profile).ToString()
if ($cap -ne 'Enabled') { throw "capability: $cap" }
$cfgAp = New-Object Windows.Networking.NetworkOperators.NetworkOperatorTetheringAccessPointConfiguration
$cfgAp.Ssid = '%s'
$cfgAp.Passphrase = '%s'
try { $cfgAp.Band = [Windows.Networking.NetworkOperators.TetheringWiFiBand]::Auto } catch { }
AwaitAct ($mgr.ConfigureAccessPointAsync($cfgAp))
$res = AwaitOp ($mgr.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
if ($null -eq $res -or $res.Status.ToString() -ne 'Success') {
  $why = 'unknown'; if ($res) { $why = $res.Status.ToString() }
  @{ ok = $false; error = "start failed: $why" } | ConvertTo-Json -Compress
  exit 0
}
@{ ok = $true; state = 'On' } | ConvertTo-Json -Compress
`, pick, psEscape(ssid), psEscape(pass))

	out, err := runTetherScript(body)
	st := &hotspotStatus{At: time.Now()}
	switch {
	case err != nil:
		st.Error = err.Error()
	default:
		parsed, err2 := parseTetherJSON(out)
		if err2 != nil {
			st.Error = err2.Error()
		} else {
			st = parsed
		}
	}
	// Force a fresh status read on the next poll.
	hotspotMu.Lock()
	hotspotCache = nil
	hotspotMu.Unlock()
	return st
}

func hotspotStop() *hotspotStatus {
	body := `
try {
  $res = AwaitOp ($mgr.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
  @{ ok = $true; state = 'Off' } | ConvertTo-Json -Compress
} catch {
  @{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
}
`
	out, err := runTetherScript(body)
	st := &hotspotStatus{At: time.Now()}
	if err != nil {
		st.Error = err.Error()
	} else if parsed, err2 := parseTetherJSON(out); err2 == nil {
		st = parsed
	} else {
		st.Error = err2.Error()
	}
	hotspotMu.Lock()
	hotspotCache = nil
	hotspotMu.Unlock()
	return st
}

func psEscape(s string) string {
	s = strings.ReplaceAll(s, "'", "''")
	return s
}
