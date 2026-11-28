package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// ---- VLESS server (security = none, plain TCP) ----------------------------
// VLESS is the v2ray-family protocol that every client understands with
// security=none, so no certificate is needed for LAN use. The PC still exits
// through the system VPN, so the client->PC hop is local and PC->internet is
// encrypted by the VPN.

func parseUUID(s string) ([]byte, error) {
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return nil, fmt.Errorf("UUID must have 32 hex digits")
	}
	return hex.DecodeString(clean)
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func (a *App) serveVLESS(ln net.Listener) {
	defer recoverToLog("accept-vless")
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go a.handleVLESSConn(c)
	}
}

func (a *App) handleVLESSConn(c net.Conn) {
	defer recoverToLog("vless")
	defer c.Close()
	tuneConn(c)
	sess := trackClient("VLESS", c.RemoteAddr().String())
	defer sess.done()

	cfg := a.snapshot()
	want, err := parseUUID(cfg.VLESSUUID)
	if err != nil {
		return
	}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	br := bufio.NewReader(c)
	head := make([]byte, 1+16+1) // version, uuid, addon length
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	if head[0] != 0x00 {
		return
	}
	if !hmac.Equal(head[1:17], want) {
		a.addLog("warn", "VLESS: UUID نامعتبر (کلاینت با این سرور هم‌خوان نیست)")
		return
	}
	if addonLen := int(head[17]); addonLen > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(addonLen)); err != nil {
			return
		}
	}

	req := make([]byte, 3) // command, port(2)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	cmd := req[0]
	port := int(req[1])<<8 | int(req[2])
	if cmd != 0x01 { // TCP only
		a.addLog("warn", fmt.Sprintf("VLESS: دستور %d پشتیبانی نمی‌شود (فقط TCP)", cmd))
		return
	}
	if port == 0 {
		return
	}

	atyp, err := br.ReadByte()
	if err != nil {
		return
	}
	var host string
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x02:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x03:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	rc, err := a.dialerFor(cfg).DialContext(ctx, "tcp", target)
	if err != nil {
		a.addLog("warn", "VLESS به "+target+" وصل نشد: "+err.Error())
		return
	}
	defer rc.Close()

	// VLESS response header: version 0, addon length 0.
	if _, err := c.Write([]byte{0x00, 0x00}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	a.addConn()
	defer a.doneConn()
	pipeCounted(c, br, rc, sess)
}
