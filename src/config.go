package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// Config is everything the user can change from the UI. It is persisted next to
// the executable so the whole app stays portable (single file + config).
type Config struct {
	SocksEnabled bool `json:"socks_enabled"`
	SocksPort    int  `json:"socks_port"`
	HTTPEnabled  bool `json:"http_enabled"`
	HTTPPort     int  `json:"http_port"`

	AuthEnabled bool   `json:"auth_enabled"`
	Username    string `json:"username"`
	Password    string `json:"password"`

	// UpstreamKind: "direct" (use the VPN/route already installed on Windows),
	// "socks5" or "http" (chain through a local/remote proxy such as v2rayN).
	UpstreamKind string `json:"upstream_kind"`
	UpstreamAddr string `json:"upstream_addr"`
	UpstreamUser string `json:"upstream_user"`
	UpstreamPass string `json:"upstream_pass"`

	// BindMode: "all" = 0.0.0.0 (LAN reachable), "loopback" = 127.0.0.1 only.
	BindMode string `json:"bind_mode"`

	// v2ray-family protocols.
	SSEnabled  bool   `json:"ss_enabled"`
	SSPort     int    `json:"ss_port"`
	SSMethod   string `json:"ss_method"`
	SSPassword string `json:"ss_password"`

	VLESSEnabled bool   `json:"vless_enabled"`
	VLESSPort    int    `json:"vless_port"`
	VLESSUUID    string `json:"vless_uuid"`

	// Trojan over TLS (self-signed certificate, clients use "allow insecure").
	TrojanEnabled  bool   `json:"trojan_enabled"`
	TrojanPort     int    `json:"trojan_port"`
	TrojanPassword string `json:"trojan_password"`

	// Subscription server (one URL that clients import once).
	SubEnabled   bool   `json:"sub_enabled"`
	SubPort      int    `json:"sub_port"`
	SubHTTPSPort int    `json:"sub_https_port"`
	SubToken     string `json:"sub_token"`

	// Windows Mobile Hotspot (last used SSID/password, for convenience).
	HotspotSSID string `json:"hotspot_ssid"`
	HotspotPass string `json:"hotspot_pass"`

	AutoCheckSec int    `json:"auto_check_sec"`
	PreferredIP  string `json:"preferred_ip"`
}

func defaultConfig() Config {
	return Config{
		SocksEnabled:  true,
		SocksPort:     1080,
		HTTPEnabled:   true,
		HTTPPort:      8080,
		AuthEnabled:   false,
		Username:      "proxy",
		Password:      "",
		UpstreamKind:  "direct",
		BindMode:      "all",
		SSEnabled:     true,
		SSPort:        8388,
		SSMethod:      "aes-256-gcm",
		VLESSEnabled:  true,
		VLESSPort:     8443,
		TrojanEnabled: true,
		TrojanPort:    2053,
		SubEnabled:    true,
		SubPort:       8081,
		SubHTTPSPort:  8444,
		AutoCheckSec:  60,
	}
}

func uniquePort(p *int, used map[int]bool, fallback int) {
	if *p <= 0 || *p > 65535 {
		*p = fallback
	}
	for used[*p] {
		*p++
		if *p > 65535 {
			*p = fallback
		}
	}
	used[*p] = true
}

func (c *Config) normalize() {
	used := map[int]bool{}
	uniquePort(&c.SocksPort, used, 1080)
	uniquePort(&c.HTTPPort, used, 8080)
	uniquePort(&c.SSPort, used, 8388)
	uniquePort(&c.VLESSPort, used, 8443)
	uniquePort(&c.TrojanPort, used, 2053)
	uniquePort(&c.SubPort, used, 8081)
	uniquePort(&c.SubHTTPSPort, used, 8444)

	switch c.SSMethod {
	case "aes-256-gcm", "aes-128-gcm":
	default:
		c.SSMethod = "aes-256-gcm"
	}
	if strings.TrimSpace(c.SSPassword) == "" {
		c.SSPassword = randomPassword(22)
	}
	if _, err := parseUUID(c.VLESSUUID); err != nil {
		c.VLESSUUID = newUUID()
	}
	if len(strings.TrimSpace(c.TrojanPassword)) < 12 {
		c.TrojanPassword = randomPassword(20)
	}
	c.TrojanPassword = strings.TrimSpace(c.TrojanPassword)
	if len(strings.TrimSpace(c.SubToken)) < 8 {
		c.SubToken = randomToken(12)
	}
	c.SubToken = strings.TrimSpace(c.SubToken)

	switch c.UpstreamKind {
	case "socks5", "http", "direct":
	default:
		c.UpstreamKind = "direct"
	}
	if c.UpstreamKind != "direct" {
		c.UpstreamAddr = strings.TrimSpace(c.UpstreamAddr)
		c.UpstreamAddr = strings.TrimPrefix(c.UpstreamAddr, "socks5://")
		c.UpstreamAddr = strings.TrimPrefix(c.UpstreamAddr, "http://")
		if c.UpstreamAddr == "" {
			c.UpstreamKind = "direct"
		}
	} else {
		c.UpstreamAddr = ""
	}
	if c.BindMode != "loopback" {
		c.BindMode = "all"
	}
	if c.AutoCheckSec < 0 {
		c.AutoCheckSec = 0
	}
	if c.AutoCheckSec > 3600 {
		c.AutoCheckSec = 3600
	}
	c.Username = strings.TrimSpace(c.Username)
	if c.Username == "" {
		c.AuthEnabled = false
	}
	if !c.AuthEnabled {
		c.Password = strings.TrimSpace(c.Password)
		if c.Password == "" {
			c.Password = ""
		}
	}
	if !c.SocksEnabled && !c.HTTPEnabled && !c.SSEnabled && !c.VLESSEnabled && !c.TrojanEnabled {
		c.SocksEnabled = true
	}
}

func (c Config) listenHost() string {
	if c.BindMode == "loopback" {
		return "127.0.0.1"
	}
	return "0.0.0.0"
}

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	if rp, err2 := filepath.EvalSymlinks(p); err2 == nil {
		p = rp
	}
	return filepath.Dir(p)
}

var configFilePath string

func resolveConfigPath() string {
	if configFilePath != "" {
		return configFilePath
	}
	dir := exeDir()
	candidate := filepath.Join(dir, "sharenet.config.json")
	if f, err := os.OpenFile(candidate, os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		f.Close()
		configFilePath = candidate
		return candidate
	}
	base := os.Getenv("APPDATA")
	if base == "" {
		base = os.TempDir()
	}
	dir = filepath.Join(base, "ShareNet")
	_ = os.MkdirAll(dir, 0o755)
	configFilePath = filepath.Join(dir, "sharenet.config.json")
	return configFilePath
}

func loadConfig() Config {
	cfg := defaultConfig()
	b, err := os.ReadFile(resolveConfigPath())
	if err != nil {
		return cfg
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}) // tolerate a Notepad BOM
	if err := json.Unmarshal(b, &cfg); err != nil {
		return defaultConfig()
	}
	cfg.normalize()
	return cfg
}

func saveConfig(cfg Config) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	p := resolveConfigPath()
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
