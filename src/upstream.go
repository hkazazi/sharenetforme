package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// chain dials outbound TCP connections either directly (so Windows' own VPN /
// route decides the exit) or through an upstream SOCKS5 / HTTP proxy.
type chain struct {
	kind string
	addr string
	user string
	pass string
}

func (c chain) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	switch c.kind {
	case "socks5":
		return dialViaSocks5(ctx, c.addr, c.user, c.pass, addr)
	case "http":
		return dialViaHTTPProxy(ctx, c.addr, c.user, c.pass, addr)
	default:
		d := &net.Dialer{Timeout: 18 * time.Second, KeepAlive: 30 * time.Second}
		return d.DialContext(ctx, "tcp", addr)
	}
}

// bufferedConn keeps the bytes that bufio already pulled off the socket.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func dialProxySocket(ctx context.Context, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 18 * time.Second, KeepAlive: 30 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cannot reach upstream proxy %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	return c, nil
}

// dialViaSocks5 performs a SOCKS5 client handshake (CONNECT) against proxyAddr.
func dialViaSocks5(ctx context.Context, proxyAddr, user, pass, target string) (net.Conn, error) {
	c, err := dialProxySocket(ctx, proxyAddr)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			c.Close()
		}
	}()

	useAuth := user != ""
	var greeting []byte
	if useAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err = c.Write(greeting); err != nil {
		return nil, err
	}
	resp := make([]byte, 2)
	if _, err = io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	if resp[0] != 0x05 {
		return nil, fmt.Errorf("upstream is not a SOCKS5 proxy")
	}
	switch resp[1] {
	case 0x00:
	case 0x02:
		if !useAuth {
			return nil, fmt.Errorf("upstream SOCKS5 requires username/password")
		}
		ub := []byte(user)
		pb := []byte(pass)
		buf := []byte{0x01, byte(len(ub))}
		buf = append(buf, ub...)
		buf = append(buf, byte(len(pb)))
		buf = append(buf, pb...)
		if _, err = c.Write(buf); err != nil {
			return nil, err
		}
		ar := make([]byte, 2)
		if _, err = io.ReadFull(c, ar); err != nil {
			return nil, err
		}
		if ar[1] != 0x00 {
			return nil, fmt.Errorf("upstream SOCKS5 rejected the credentials")
		}
	case 0xFF:
		return nil, fmt.Errorf("upstream SOCKS5 rejected all auth methods")
	default:
		return nil, fmt.Errorf("upstream SOCKS5 wants an unsupported auth method")
	}

	host, portStr, splitErr := net.SplitHostPort(target)
	if splitErr != nil {
		return nil, splitErr
	}
	port, convErr := strconv.Atoi(portStr)
	if convErr != nil {
		return nil, convErr
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err = c.Write(req); err != nil {
		return nil, err
	}

	head := make([]byte, 4)
	if _, err = io.ReadFull(c, head); err != nil {
		return nil, err
	}
	if head[0] != 0x05 {
		return nil, fmt.Errorf("bad SOCKS5 reply")
	}
	if head[1] != 0x00 {
		return nil, fmt.Errorf("upstream SOCKS5 refused CONNECT (code %d)", head[1])
	}
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err = io.ReadFull(c, l); err != nil {
			return nil, err
		}
		skip = int(l[0])
	default:
		return nil, fmt.Errorf("bad SOCKS5 address type")
	}
	if _, err = io.CopyN(io.Discard, c, int64(skip+2)); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// dialViaHTTPProxy opens a CONNECT tunnel through an HTTP proxy.
func dialViaHTTPProxy(ctx context.Context, proxyAddr, user, pass, target string) (net.Conn, error) {
	c, err := dialProxySocket(ctx, proxyAddr)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			c.Close()
		}
	}()

	var sb strings.Builder
	sb.WriteString("CONNECT " + target + " HTTP/1.1\r\n")
	sb.WriteString("Host: " + target + "\r\n")
	sb.WriteString("Proxy-Connection: keep-alive\r\n")
	sb.WriteString("User-Agent: ShareNet/" + appVersion + "\r\n")
	if user != "" {
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		sb.WriteString("Proxy-Authorization: Basic " + token + "\r\n")
	}
	sb.WriteString("\r\n")
	if _, err = io.WriteString(c, sb.String()); err != nil {
		return nil, err
	}

	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("HTTP upstream did not answer: %w", err)
	}
	if res.Body != nil {
		defer res.Body.Close()
	}
	if res.StatusCode != http.StatusOK {
		if res.StatusCode == http.StatusProxyAuthRequired {
			return nil, fmt.Errorf("HTTP upstream requires a username/password (407)")
		}
		return nil, fmt.Errorf("HTTP upstream refused CONNECT: %s", res.Status)
	}
	_ = c.SetDeadline(time.Time{})
	return &bufferedConn{Conn: c, r: br}, nil
}

// pipeConn copies data both ways between the client and the remote host.
// clientReader is used for the client->remote direction so that any bytes the
// handshake already buffered are not lost.
func pipeConn(client net.Conn, clientReader io.Reader, remote net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, clientReader)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, remote)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
