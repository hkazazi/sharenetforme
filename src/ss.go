package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// ---- Shadowsocks AEAD (SIP004) server -------------------------------------
// Supported ciphers: aes-256-gcm, aes-128-gcm (both in the Go standard library,
// and both understood by v2rayNG / v2rayN / V2Box / sing-box / Clash).

func evpBytesToKey(password string, keyLen int) []byte {
	var out []byte
	var prev []byte
	for len(out) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen]
}

func hkdfSHA1(secret, salt, info []byte, outLen int) []byte {
	ext := hmac.New(sha1.New, salt)
	ext.Write(secret)
	prk := ext.Sum(nil)

	out := make([]byte, 0, outLen)
	var t []byte
	for counter := byte(1); len(out) < outLen; counter++ {
		m := hmac.New(sha1.New, prk)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{counter})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:outLen]
}

func ssKeyLen(method string) (int, error) {
	switch method {
	case "aes-256-gcm":
		return 32, nil
	case "aes-128-gcm":
		return 16, nil
	}
	return 0, fmt.Errorf("cipher %q is not supported", method)
}

type ssStream struct {
	aead  cipher.AEAD
	nonce []byte
	count uint64
}

func newSSStream(key []byte) (*ssStream, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &ssStream{aead: a, nonce: make([]byte, a.NonceSize())}, nil
}

func (s *ssStream) nextNonce() []byte {
	binary.LittleEndian.PutUint64(s.nonce, s.count)
	s.count++
	return s.nonce
}

// sealChunk appends one Shadowsocks AEAD chunk (length block + payload block).
func (s *ssStream) sealChunk(dst, plain []byte) []byte {
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(plain)))
	dst = s.aead.Seal(dst, s.nextNonce(), lenBuf[:], nil)
	return s.aead.Seal(dst, s.nextNonce(), plain, nil)
}

func (s *ssStream) readChunk(r io.Reader) ([]byte, error) {
	head := make([]byte, 2+s.aead.Overhead())
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	lb, err := s.aead.Open(head[:0], s.nextNonce(), head, nil)
	if err != nil {
		return nil, fmt.Errorf("bad length block: %w", err)
	}
	if len(lb) != 2 {
		return nil, fmt.Errorf("bad length block size")
	}
	n := int(binary.BigEndian.Uint16(lb))
	buf := make([]byte, n+s.aead.Overhead())
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	pl, err := s.aead.Open(buf[:0], s.nextNonce(), buf, nil)
	if err != nil {
		return nil, fmt.Errorf("bad payload block: %w", err)
	}
	return pl, nil
}

func (a *App) serveSS(ln net.Listener) {
	defer recoverToLog("accept-shadowsocks")
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go a.handleSSConn(c)
	}
}

func (a *App) handleSSConn(c net.Conn) {
	defer recoverToLog("shadowsocks")
	defer c.Close()
	tuneConn(c)
	sess := trackClient("Shadowsocks", c.RemoteAddr().String())
	defer sess.done()

	cfg := a.snapshot()
	keyLen, err := ssKeyLen(cfg.SSMethod)
	if err != nil {
		return
	}
	master := evpBytesToKey(cfg.SSPassword, keyLen)

	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	salt := make([]byte, keyLen)
	if _, err := io.ReadFull(c, salt); err != nil {
		return
	}
	in, err := newSSStream(hkdfSHA1(master, salt, []byte("ss-subkey"), keyLen))
	if err != nil {
		return
	}
	first, err := in.readChunk(c)
	if err != nil {
		a.addLog("warn", "SS: هدر قابل خواندن نبود — رمز/متد کلاینت با سرور یکی نیست")
		return
	}
	dst, off, err := parseSocksAddr(first)
	if err != nil || dst.Port == 0 {
		return
	}
	target := dst.String()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	rc, err := a.dialerFor(cfg).DialContext(ctx, "tcp", target)
	if err != nil {
		a.addLog("warn", "SS به "+target+" وصل نشد: "+err.Error())
		return
	}
	defer rc.Close()

	outSalt := make([]byte, keyLen)
	if _, err := rand.Read(outSalt); err != nil {
		return
	}
	out, err := newSSStream(hkdfSHA1(master, outSalt, []byte("ss-subkey"), keyLen))
	if err != nil {
		return
	}
	if _, err := c.Write(outSalt); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	a.addConn()
	defer a.doneConn()

	if rest := first[off:]; len(rest) > 0 {
		if _, err := rc.Write(rest); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	go func() { // client -> remote
		defer func() { done <- struct{}{} }()
		for {
			chunk, err := in.readChunk(c)
			if err != nil {
				_ = rc.Close()
				return
			}
			if len(chunk) == 0 {
				continue
			}
			sess.Up.Add(int64(len(chunk)))
			if _, err := rc.Write(chunk); err != nil {
				return
			}
		}
	}()
	go func() { // remote -> client
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 0x3FFF)
		var wbuf []byte
		for {
			n, err := rc.Read(buf)
			if n > 0 {
				sess.Down.Add(int64(n))
				wbuf = out.sealChunk(wbuf[:0], buf[:n])
				if _, werr := c.Write(wbuf); werr != nil {
					_ = rc.Close()
					return
				}
			}
			if err != nil {
				_ = c.Close()
				return
			}
		}
	}()
	<-done
	<-done
}
