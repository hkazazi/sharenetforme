package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// GeoInfo is the "which country do I come out of?" answer, measured through the
// very same path a connected device would use.
type GeoInfo struct {
	OK           bool   `json:"ok"`
	IP           string `json:"ip"`
	Country      string `json:"country"`
	CountryCode  string `json:"country_code"`
	City         string `json:"city"`
	ISP          string `json:"isp"`
	Provider     string `json:"provider"`
	LatencyMs    int64  `json:"latency_ms"`
	Error        string `json:"error,omitempty"`
	CheckedAt    string `json:"checked_at"`
	DirectIP     string `json:"direct_ip"`
	DirectCC     string `json:"direct_cc"`
	DirectCo     string `json:"direct_country"`
	DirectFailed bool   `json:"direct_failed"`
}

type geoProvider struct {
	name string
	url  string
	// parse returns ip, country, countryCode, city, isp
	parse func(map[string]any) (string, string, string, string, string)
}

func jwalk(m map[string]any, path ...string) map[string]any {
	cur := m
	for i, key := range path {
		if i == len(path)-1 {
			break
		}
		next, ok := cur[key].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

func jstr(m map[string]any, path ...string) string {
	if m == nil {
		return ""
	}
	cur := m
	for i, key := range path {
		v, ok := cur[key]
		if !ok {
			return ""
		}
		if i == len(path)-1 {
			switch t := v.(type) {
			case string:
				return strings.TrimSpace(t)
			case float64:
				return strconv.FormatFloat(t, 'f', -1, 64)
			case bool:
				return ""
			default:
				return ""
			}
		}
		next, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		cur = next
	}
	return ""
}

func geoProviders() []geoProvider {
	return []geoProvider{
		{
			name: "ipwho.is",
			url:  "https://ipwho.is/",
			parse: func(m map[string]any) (string, string, string, string, string) {
				return jstr(m, "ip"), jstr(m, "country"), strings.ToUpper(jstr(m, "country_code")),
					jstr(m, "city"), jstr(m, "connection", "isp")
			},
		},
		{
			name: "ipapi.is",
			url:  "https://api.ipapi.is/",
			parse: func(m map[string]any) (string, string, string, string, string) {
				return jstr(m, "ip"), jstr(m, "location", "country"), strings.ToUpper(jstr(m, "location", "country_code")),
					jstr(m, "location", "city"), jstr(m, "asn", "org")
			},
		},
		{
			name: "ifconfig.co",
			url:  "https://ifconfig.co/json",
			parse: func(m map[string]any) (string, string, string, string, string) {
				return jstr(m, "ip"), jstr(m, "country"), strings.ToUpper(jstr(m, "country_iso")),
					jstr(m, "city"), jstr(m, "asn_org")
			},
		},
		{
			name: "freeipapi.com",
			url:  "https://freeipapi.com/api/json",
			parse: func(m map[string]any) (string, string, string, string, string) {
				return jstr(m, "ipAddress"), jstr(m, "countryName"), strings.ToUpper(jstr(m, "countryCode")),
					jstr(m, "cityName"), ""
			},
		},
		{
			name: "ip-api.com",
			url:  "http://ip-api.com/json/?fields=status,country,countryCode,city,isp,query",
			parse: func(m map[string]any) (string, string, string, string, string) {
				if jstr(m, "status") != "success" {
					return "", "", "", "", ""
				}
				return jstr(m, "query"), jstr(m, "country"), strings.ToUpper(jstr(m, "countryCode")),
					jstr(m, "city"), jstr(m, "isp")
			},
		},
		{
			name: "myip.com",
			url:  "https://api.myip.com",
			parse: func(m map[string]any) (string, string, string, string, string) {
				return jstr(m, "ip"), jstr(m, "country"), strings.ToUpper(jstr(m, "cc")), "", ""
			},
		},
	}
}

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 ShareNet/" + appVersion

func geoClient(c chain, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           c.DialContext,
			TLSHandshakeTimeout:   12 * time.Second,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     true,
		},
	}
}

func fetchJSON(cl *http.Client, url string) (map[string]any, time.Duration, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "application/json,text/plain,*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")

	start := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		return nil, time.Since(start), err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 96*1024))
	took := time.Since(start)
	if err != nil {
		return nil, took, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, took, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, took, fmt.Errorf("پاسخ JSON نامعتبر")
	}
	return m, took, nil
}

// checkGeo measures the exit IP through the given chain, trying providers in
// order until one answers.
func checkGeo(c chain, timeout time.Duration) GeoInfo {
	info := GeoInfo{CheckedAt: time.Now().Format("15:04:05")}
	cl := geoClient(c, timeout)
	var lastErr error
	for _, p := range geoProviders() {
		m, took, err := fetchJSON(cl, p.url)
		if err != nil {
			lastErr = fmt.Errorf("%s: %v", p.name, err)
			continue
		}
		ip, country, cc, city, isp := p.parse(m)
		if ip == "" {
			lastErr = fmt.Errorf("%s: IP در پاسخ نبود", p.name)
			continue
		}
		info.OK = true
		info.IP = ip
		info.Country = country
		info.CountryCode = cc
		info.City = city
		info.ISP = isp
		info.Provider = p.name
		info.LatencyMs = took.Milliseconds()
		info.Error = ""
		return info
	}
	info.Error = "اتصال به سرویسهای تشخیص IP ممکن نشد"
	if lastErr != nil {
		info.Error = lastErr.Error()
	}
	return info
}

// directGeo looks up the machine's own exit IP (ignoring our proxy) so the UI can
// show whether the proxy really changes the route.
func directGeo(timeout time.Duration) (ip, cc, country string) {
	cl := geoClient(chain{kind: "direct"}, timeout)
	m, _, err := fetchJSON(cl, "https://ipwho.is/")
	if err == nil {
		if s := jstr(m, "ip"); s != "" {
			return s, strings.ToUpper(jstr(m, "country_code")), jstr(m, "country")
		}
	}
	m, _, err = fetchJSON(cl, "https://api.myip.com")
	if err == nil {
		return jstr(m, "ip"), strings.ToUpper(jstr(m, "cc")), jstr(m, "country")
	}
	return "", "", ""
}
