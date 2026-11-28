package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Trojan (trojan-gfw) over TLS. The client starts with
//
//	hex(SHA224(password)) CRLF CMD ATYP ADDR PORT CRLF
//
// and the rest of the stream is the tunnel. No reply is sent on success, which
// is what v2ray/xray/sing-box clients expect.
func (a *App) serveTrojan(ln net.Listener) {
	defer recoverToLog("accept-trojan")
	cfg, err := serverTLSConfig()
	if err != nil {
		a.addLog("error", "گواهی TLS ساخته نشد: "+err.Error())
		return
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		tc := tls.Server(c, cfg)
		go a.handleTrojanConn(tc)
	}
}

func (a *App) handleTrojanConn(c net.Conn) {
	defer recoverToLog("trojan")
	defer c.Close()
	tuneConn(c)
	sess := trackClient("Trojan", c.RemoteAddr().String())
	defer sess.done()
	_ = c.SetDeadline(time.Now().Add(40 * time.Second))

	if err := c.(*tls.Conn).Handshake(); err != nil {
		return
	}

	cfg := a.snapshot()
	br := bufio.NewReaderSize(c, 4096)

	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 8 || len(line) > 128 {
		return
	}
	got := strings.ToLower(line)
	sum := sha256.Sum224([]byte(cfg.TrojanPassword))
	want := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		a.addLog("warn", "Trojan: رمز نادرست از "+c.RemoteAddr().String())
		return
	}

	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	cmd, atyp := head[0], head[1]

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
		if err != nil || l == 0 {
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
	// Trailing CRLF after the address.
	if _, err := br.Discard(2); err != nil {
		return
	}

	if cmd != 0x01 {
		a.addLog("warn", "Trojan: دستور پشتیبانی‌نشده (UDP) رد شد")
		return
	}
	if port == 0 {
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	rc, err := a.dialerFor(cfg).DialContext(ctx, "tcp", target)
	if err != nil {
		a.addLog("warn", "Trojan به "+target+" وصل نشد: "+err.Error())
		return
	}
	defer rc.Close()

	_ = c.SetDeadline(time.Time{})
	a.addConn()
	defer a.doneConn()
	pipeCounted(c, br, rc, sess)
}
