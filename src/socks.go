package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// serveSOCKS accepts SOCKS5 clients (CONNECT only) and tunnels them through the
// configured upstream chain.
func (a *App) serveSOCKS(ln net.Listener) {
	defer recoverToLog("accept-socks5")
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go a.handleSOCKSConn(c)
	}
}

func (a *App) handleSOCKSConn(c net.Conn) {
	defer recoverToLog("socks5")
	defer c.Close()
	tuneConn(c)
	sess := trackClient("SOCKS5", c.RemoteAddr().String())
	defer sess.done()
	_ = c.SetDeadline(time.Now().Add(45 * time.Second))
	br := bufio.NewReader(c)

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return // not SOCKS5
	}
	nMethods := int(hdr[1])
	if nMethods <= 0 || nMethods > 32 {
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	cfg := a.snapshot()
	wantAuth := cfg.AuthEnabled && cfg.Username != ""

	if wantAuth {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
			}
		}
		if !hasUserPass {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		if err := socksUserPass(br, c, cfg.Username, cfg.Password); err != nil {
			return
		}
	} else {
		hasNoAuth := false
		for _, m := range methods {
			if m == 0x00 {
				hasNoAuth = true
			}
		}
		if !hasNoAuth {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	reqHead := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHead); err != nil {
		return
	}
	if reqHead[0] != 0x05 {
		return
	}
	cmd := reqHead[1]
	atyp := reqHead[3]

	var host string
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(pb[0])<<8 | int(pb[1])

	if cmd == 0x03 {
		a.serveUDPAssociate(c, br, cfg)
		return
	}
	if cmd != 0x01 {
		// BIND is not supported.
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		a.addLog("warn", fmt.Sprintf("درخواست SOCKS غیر CONNECT (cmd=%d) رد شد", cmd))
		return
	}
	if port == 0 {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	rc, err := a.dialerFor(cfg).DialContext(ctx, "tcp", target)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		a.addLog("warn", "SOCKS به "+target+" وصل نشد: "+err.Error())
		return
	}
	defer rc.Close()

	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	a.addConn()
	defer a.doneConn()
	pipeCounted(c, br, rc, sess)
}

// socksUserPass implements RFC 1929 username/password auth.
func socksUserPass(br *bufio.Reader, c net.Conn, user, pass string) error {
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		return err
	}
	if head[0] != 0x01 {
		return fmt.Errorf("unsupported auth version")
	}
	u := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, u); err != nil {
		return err
	}
	pl := make([]byte, 1)
	if _, err := io.ReadFull(br, pl); err != nil {
		return err
	}
	p := make([]byte, int(pl[0]))
	if _, err := io.ReadFull(br, p); err != nil {
		return err
	}
	okU := subtle.ConstantTimeCompare(u, []byte(user)) == 1
	okP := subtle.ConstantTimeCompare(p, []byte(pass)) == 1
	if !okU || !okP {
		_, _ = c.Write([]byte{0x01, 0x01})
		return fmt.Errorf("bad credentials")
	}
	_, err := c.Write([]byte{0x01, 0x00})
	return err
}
