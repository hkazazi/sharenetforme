package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

var errShortAddr = errors.New("short socks address")

func parseSocksAddr(b []byte) (*net.UDPAddr, int, error) {
	if len(b) < 1 {
		return nil, 0, errShortAddr
	}
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return nil, 0, errShortAddr
		}
		return &net.UDPAddr{IP: net.IP(append([]byte(nil), b[1:5]...)), Port: int(b[5])<<8 | int(b[6])}, 7, nil
	case 0x04:
		if len(b) < 19 {
			return nil, 0, errShortAddr
		}
		return &net.UDPAddr{IP: net.IP(append([]byte(nil), b[1:17]...)), Port: int(b[17])<<8 | int(b[18])}, 19, nil
	case 0x03:
		if len(b) < 2 {
			return nil, 0, errShortAddr
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return nil, 0, errShortAddr
		}
		host := string(b[2 : 2+l])
		port := int(b[2+l])<<8 | int(b[2+l+1])
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return nil, 0, errors.New("cannot resolve " + host)
		}
		return &net.UDPAddr{IP: ips[0], Port: port}, 2 + l + 2, nil
	}
	return nil, 0, errShortAddr
}

func encodeSocksAddr(a *net.UDPAddr) []byte {
	out := make([]byte, 0, 22)
	if ip4 := a.IP.To4(); ip4 != nil {
		out = append(out, 0x01)
		out = append(out, ip4...)
	} else {
		out = append(out, 0x04)
		out = append(out, a.IP.To16()...)
	}
	return append(out, byte(a.Port>>8), byte(a.Port))
}

// serveUDPAssociate implements SOCKS5 UDP ASSOCIATE: the client keeps this TCP
// connection open as a control channel and sends datagrams to the relay address
// we return. Needed for DNS, QUIC and anything else that is not TCP.
func (a *App) serveUDPAssociate(c net.Conn, br *bufio.Reader, cfg Config) {
	defer recoverToLog("udp-associate")
	sess := trackClient("SOCKS5-UDP", c.RemoteAddr().String())
	defer sess.done()
	if cfg.UpstreamKind != "direct" {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		a.addLog("warn", "UDP فقط در حالت «مستقیم» پشتیبانی می‌شود")
		return
	}

	bindIP := net.IP{0, 0, 0, 0}
	if ta, ok := c.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil && !ta.IP.IsUnspecified() {
		bindIP = ta.IP
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer uc.Close()

	ua := uc.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00}
	if ip4 := ua.IP.To4(); ip4 != nil && !ua.IP.IsUnspecified() {
		reply = append(reply, 0x01)
		reply = append(reply, ip4...)
	} else {
		reply = append(reply, 0x01, 0, 0, 0, 0)
	}
	reply = append(reply, byte(ua.Port>>8), byte(ua.Port))
	if _, err := c.Write(reply); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	a.addConn()
	defer a.doneConn()

	var mu sync.Mutex
	targets := map[string]*net.UDPConn{}
	var clientAddr *net.UDPAddr
	done := make(chan struct{})

	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, src, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
				continue // fragmented datagrams are not supported
			}
			mu.Lock()
			clientAddr = src
			mu.Unlock()

			dst, off, err := parseSocksAddr(buf[3:n])
			if err != nil || dst.Port == 0 {
				continue
			}
			payload := make([]byte, n-3-off)
			copy(payload, buf[3+off:n])

			key := dst.String()
			mu.Lock()
			tc := targets[key]
			mu.Unlock()
			if tc == nil {
				tc, err = net.DialUDP("udp", nil, dst)
				if err != nil {
					continue
				}
				mu.Lock()
				targets[key] = tc
				mu.Unlock()
				go func(tc *net.UDPConn, dst *net.UDPAddr) {
					rbuf := make([]byte, 65535)
					for {
						rn, err := tc.Read(rbuf)
						if err != nil {
							return
						}
						mu.Lock()
						ca := clientAddr
						mu.Unlock()
						if ca == nil {
							continue
						}
						out := make([]byte, 0, 3+22+rn)
						out = append(out, 0, 0, 0)
						out = append(out, encodeSocksAddr(dst)...)
						out = append(out, rbuf[:rn]...)
						_, _ = uc.WriteToUDP(out, ca)
					}
				}(tc, dst)
			}
			_, _ = tc.Write(payload)
		}
	}()

	// The association lives as long as this control connection.
	_, _ = io.Copy(io.Discard, br)
	_ = uc.Close()
	<-done
	mu.Lock()
	for _, tc := range targets {
		_ = tc.Close()
	}
	targets = map[string]*net.UDPConn{}
	mu.Unlock()
}
