package main

import (
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type IfaceInfo struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	Kind string `json:"kind"` // lan | vpn | other
}

func isPrivateIPv4(ip net.IP) bool {
	return ip.IsPrivate() && ip.To4() != nil
}

func looksLikeVPN(name string) bool {
	n := strings.ToLower(name)
	keys := []string{"wireguard", "wg", "openvpn", "tap", "tun", "vpn", "zerotier", "tailscale",
		"ppp", "sstp", "softether", "nordlynx", "proton", "wintun", "amnezia", "clash", "sing", "xray", "v2ray"}
	for _, k := range keys {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

func ifaceScore(name string, ip net.IP, kind string) int {
	s := 0
	if ip4 := ip.To4(); ip4 != nil {
		switch {
		case ip4[0] == 192 && ip4[1] == 168:
			s += 100
		case ip4[0] == 10:
			s += 90
		case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
			s += 75
		default:
			s += 50
		}
	}
	n := strings.ToLower(name)
	for _, k := range []string{"wi-fi", "wifi", "wlan", "wireless", "بی‌سیم"} {
		if strings.Contains(n, k) {
			s += 45
		}
	}
	for _, k := range []string{"ethernet", "local area", "lan"} {
		if strings.Contains(n, k) {
			s += 25
		}
	}
	for _, k := range []string{"vethernet", "hyper-v", "vmware", "virtualbox", "docker", "wsl", "bluetooth", "virtual", "default switch", "loopback", "npcap", "teredo"} {
		if strings.Contains(n, k) {
			s -= 70
		}
	}
	if kind == "vpn" {
		s -= 30
	}
	if kind == "virtual" {
		s -= 60
	}
	return s
}

// listInterfaces returns every usable IPv4 address of the machine, marked as
// LAN / VPN / other, so the user can pick which address goes into the QR code.
func listInterfaces() []IfaceInfo {
	var out []IfaceInfo
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, ad := range addrs {
			var ip net.IP
			switch v := ad.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() == nil {
				continue
			}
			ip = ip.To4()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			kind := "other"
			name := strings.ToLower(ifc.Name)
			isVirt := false
			for _, k := range []string{"vethernet", "hyper-v", "vmware", "virtualbox", "docker", "wsl", "virtual", "default switch", "npcap"} {
				if strings.Contains(name, k) {
					isVirt = true
					break
				}
			}
			if looksLikeVPN(ifc.Name) {
				kind = "vpn"
			} else if isVirt {
				kind = "virtual"
			} else if isPrivateIPv4(ip) {
				kind = "lan"
			}
			out = append(out, IfaceInfo{Name: ifc.Name, IP: ip.String(), Kind: kind})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		si := ifaceScore(out[i].Name, net.ParseIP(out[i].IP), out[i].Kind)
		sj := ifaceScore(out[j].Name, net.ParseIP(out[j].IP), out[j].Kind)
		if si != sj {
			return si > sj
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func pickIP(ifaces []IfaceInfo, preferred string) string {
	if preferred != "" {
		for _, i := range ifaces {
			if i.IP == preferred {
				return i.IP
			}
		}
	}
	if len(ifaces) > 0 {
		return ifaces[0].IP
	}
	return "127.0.0.1"
}

// probeSocks5 reports whether addr answers a SOCKS5 greeting.
func probeSocks5(addr string, timeout time.Duration) bool {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	resp := make([]byte, 2)
	if _, err := c.Read(resp); err != nil {
		return false
	}
	return resp[0] == 0x05
}

type ProxyCandidate struct {
	Addr string `json:"addr"`
	Kind string `json:"kind"` // socks5 | http
}

// detectLocalProxies finds local ports that are very likely a VPN client's own
// SOCKS/HTTP listener (v2rayN, Xray, Clash, sing-box, ...). Ports used by
// ShareNet itself are skipped, otherwise the app would advertise itself.
func detectLocalProxies(exclude map[int]bool) []ProxyCandidate {
	ports := []int{10808, 10809, 10801, 1080, 7890, 7891, 7897, 7892, 2080, 2081, 8889, 8888, 1087, 1086, 3128, 9050, 20170, 20171, 10080, 9150, 8085, 2334}

	var out []ProxyCandidate
	seen := map[int]bool{}
	for _, p := range ports {
		if seen[p] || exclude[p] {
			continue
		}
		seen[p] = true
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
		if probeSocks5(addr, 350*time.Millisecond) {
			out = append(out, ProxyCandidate{Addr: addr, Kind: "socks5"})
			continue
		}
		c, err := net.DialTimeout("tcp", addr, 220*time.Millisecond)
		if err == nil {
			c.Close()
			out = append(out, ProxyCandidate{Addr: addr, Kind: "http"})
		}
	}
	return out
}

// systemProxyFromRegistry reads the WinINET proxy that VPN clients (v2rayN,
// Clash, ...) set when "system proxy" is enabled. The value can be a single
// host:port or a per-protocol list such as socks=127.0.0.1:1080;http=127.0.0.1:10809.
func systemProxyFromRegistry() string {
	defer func() { _ = recover() }()
	cmd := exec.Command("reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "/v", "ProxyServer")
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "ProxyServer") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				return parseProxyServerValue(fields[len(fields)-1])
			}
		}
	}
	return ""
}

func parseProxyServerValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.Contains(v, "=") {
		for _, part := range strings.Split(v, ";") {
			if _, addr, ok := strings.Cut(part, "="); ok && strings.TrimSpace(addr) != "" {
				return normalizeHostPort(addr)
			}
		}
		return ""
	}
	return normalizeHostPort(v)
}

func normalizeHostPort(v string) string {
	v = strings.TrimSpace(v)
	for _, p := range []string{"http://", "https://", "socks5://", "socks4://", "socks://"} {
		v = strings.TrimPrefix(v, p)
	}
	v = strings.TrimSuffix(v, "/")
	if _, _, err := net.SplitHostPort(v); err != nil {
		v = net.JoinHostPort(v, "80")
	}
	return v
}

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

// addFirewallRule asks for elevation once and opens the two proxy ports for
// inbound connections on private/domain networks.
func addFirewallRule(ports []int) error {
	if len(ports) == 0 {
		return fmt.Errorf("هیچ پورتی فعال نیست")
	}
	list := make([]string, 0, len(ports))
	for _, p := range ports {
		list = append(list, strconv.Itoa(p))
	}
	joined := strings.Join(list, ",")
	inner := `netsh advfirewall firewall delete rule name="ShareNet" >nul 2>&1 & netsh advfirewall firewall add rule name="ShareNet" dir=in action=allow protocol=TCP localport=` + joined + ` profile=any`
	ps := `Start-Process -FilePath cmd.exe -ArgumentList '/c ` + inner + `' -Verb RunAs -WindowStyle Hidden`
	cmd := exec.Command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("افزودن قانون فایروال ناموفق بود (اجازه مدیر داده نشد؟): %s", msg)
	}
	return nil
}
