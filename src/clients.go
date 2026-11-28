package main

import (
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ClientSession is one device seen on one protocol. Bytes are counted on the
// client side of every tunnel, so the UI can show whether a device actually
// reaches the app and how much traffic went through.
type ClientSession struct {
	IP       string
	Proto    string
	First    time.Time
	Last     atomic.Int64
	Up       atomic.Int64
	Down     atomic.Int64
	Active   atomic.Int64
	Requests atomic.Int64
}

var (
	clientMu    sync.RWMutex
	clientMap   = map[string]*ClientSession{}
	clientOrder []string
)

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	return host
}

// trackClient returns the session for (proto, ip), creating it on first use.
func trackClient(proto, remoteAddr string) *ClientSession {
	ip := clientIP(remoteAddr)
	if ip == "" {
		ip = "?"
	}
	key := proto + "|" + ip
	now := time.Now().Unix()

	clientMu.Lock()
	defer clientMu.Unlock()
	s, ok := clientMap[key]
	if !ok {
		s = &ClientSession{IP: ip, Proto: proto, First: time.Now()}
		clientMap[key] = s
		clientOrder = append(clientOrder, key)
		// Keep the newest 60 devices; older ones are dropped.
		if len(clientOrder) > 60 {
			drop := clientOrder[0]
			clientOrder = clientOrder[1:]
			delete(clientMap, drop)
		}
	}
	s.Last.Store(now)
	s.Active.Add(1)
	s.Requests.Add(1)
	return s
}

func (s *ClientSession) touch() { s.Last.Store(time.Now().Unix()) }

func (s *ClientSession) done() { s.Active.Add(-1); s.touch() }

// ClientJSON is the state representation shown in the UI.
type ClientJSON struct {
	IP       string `json:"ip"`
	Proto    string `json:"proto"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
	Active   int64  `json:"active"`
	Requests int64  `json:"requests"`
	First    string `json:"first_seen"`
	Last     string `json:"last_seen"`
}

func clientSnapshot() []ClientJSON {
	clientMu.RLock()
	keys := append([]string(nil), clientOrder...)
	sessions := make([]*ClientSession, 0, len(keys))
	for _, k := range keys {
		sessions = append(sessions, clientMap[k])
	}
	clientMu.RUnlock()

	now := time.Now().Unix()
	out := make([]ClientJSON, 0, len(sessions))
	for _, s := range sessions {
		last := s.Last.Load()
		if now-last > 1800 { // nothing for 30 minutes: not shown
			continue
		}
		out = append(out, ClientJSON{
			IP:       s.IP,
			Proto:    s.Proto,
			Up:       s.Up.Load(),
			Down:     s.Down.Load(),
			Active:   s.Active.Load(),
			Requests: s.Requests.Load(),
			First:    s.First.Format("15:04:05"),
			Last:     time.Unix(last, 0).Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out
}

// --- byte counting wrappers ----------------------------------------------

type countReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

func closeWriteSide(c net.Conn) {
	type netConner interface{ NetConn() net.Conn }
	if nc, ok := c.(netConner); ok {
		c = nc.NetConn()
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// pipeCounted relays both directions and credits the bytes to the session:
// bytes read from the client are "up", bytes written to the client are "down".
func pipeCounted(client net.Conn, clientReader io.Reader, remote net.Conn, s *ClientSession) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, &countReader{r: clientReader, n: &s.Up})
		closeWriteSide(remote)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(&countWriter{w: client, n: &s.Down}, remote)
		closeWriteSide(client)
		done <- struct{}{}
	}()
	<-done
	<-done
}
