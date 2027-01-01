package caddy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

// startEdge serves handler behind a.example and returns a function that
// reloads Caddy with another config.
func startEdge(t *testing.T, edge caddyconfig.Options, handler http.HandlerFunc) (f *fixture, reload func()) {
	t.Helper()
	if testing.Short() {
		t.Skip("starts the embedded Caddy")
	}
	f, _, dataDir := newFixture(t)
	backend := httptest.NewServer(handler)
	t.Cleanup(backend.Close)
	f.upstreams[0] = strings.TrimPrefix(backend.URL, "http://")
	f.edge = edge
	c := &Runtime{}
	t.Cleanup(func() {
		if err := c.Stop(); err != nil {
			t.Errorf("stop: %v", err)
		}
	})
	serial := int64(100)
	reload = func() {
		t.Helper()
		serial++
		f.setCertificate("c-tls", "c.example", serial)
		if err := c.Load(f.render(dataDir)); err != nil {
			t.Fatalf("load: %v", err)
		}
	}
	reload()
	return f, reload
}

func httpsClient(sni string, http2 bool) *http.Client {
	return &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: http2, DisableKeepAlives: !http2,
		TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true}}}
}

func TestDefaultResponseHeaders(t *testing.T) {
	f, _ := startEdge(t, caddyconfig.Options{ResponseHeaders: map[string]string{
		"X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin"}},
		func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Referrer-Policy", "no-referrer") })

	check := func(what string, h http.Header, referrer string) {
		t.Helper()
		if got := h.Values("Referrer-Policy"); len(got) != 1 || got[0] != referrer {
			t.Errorf("%s: Referrer-Policy = %q, want only %q", what, got, referrer)
		}
		if got := h.Values("X-Content-Type-Options"); len(got) != 1 || got[0] != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q", what, got)
		}
	}
	for what, referrer := range map[string]string{"a.example": "no-referrer", "missing.wild.example": "strict-origin"} {
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", f.ports["a-https"]), nil)
		req.Host = what
		resp, err := httpsClient(what, false).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		check(what, resp.Header, referrer)
	}
	if _, _, h := get(t, http.DefaultClient, f.ports["a-http"], "same.example", "/"); h.Get("X-Content-Type-Options") != "" {
		t.Error("a plain HTTP response got the default headers")
	}
}

func TestTrustedProxies(t *testing.T) {
	for _, tc := range []struct{ trusted, want string }{
		{"127.0.0.1/32", "198.51.100.7, 127.0.0.1"},
		{"192.0.2.1/32", "127.0.0.1"},
	} {
		f, _ := startEdge(t, caddyconfig.Options{TrustedProxies: []string{tc.trusted}},
			func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Header.Get("X-Forwarded-For")) })
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", f.ports["a-http"]), nil)
		req.Host = "same.example"
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != tc.want {
			t.Errorf("trusting %s: X-Forwarded-For = %q, want %q", tc.trusted, body, tc.want)
		}
	}
}

func TestTLSPassthrough(t *testing.T) {
	cert, key := certificate(t, "device.example", 77)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	device, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	go func() {
		for {
			conn, err := device.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	f, reload := startEdge(t, caddyconfig.Options{TLSPassthrough: &caddyconfig.TLSPassthrough{
		ServerNames: `^[a-z]+\.wild\.example$`, Upstream: device.Addr().String()}},
		func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "app") })

	dial := func(sni string, alpn ...string) *tls.Conn {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", f.ports["a-https"]),
			&tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: alpn})
		if err != nil {
			t.Fatalf("%s %v: %v", sni, alpn, err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	for _, tc := range []struct {
		sni    string
		alpn   []string
		serial int64
	}{
		{"x.wild.example", nil, 77},
		{"x.wild.example", []string{"irc"}, 77},
		{"x.wild.example", []string{"h2", "http/1.1"}, 3},
		{"x.wild.example", []string{"http/1.1"}, 3},
		{"a.example", nil, 1},
	} {
		if got := dial(tc.sni, tc.alpn...).ConnectionState().PeerCertificates[0].SerialNumber.Int64(); got != tc.serial {
			t.Errorf("%s offering %v got certificate %d, want %d", tc.sni, tc.alpn, got, tc.serial)
		}
	}

	conn := dial("x.wild.example")
	echo := func(text string) {
		t.Helper()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		got := make([]byte, len(text))
		if _, err := io.WriteString(conn, text); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != text {
			t.Fatalf("echo = %q %v, want %q", got, err, text)
		}
	}
	echo("before")
	reload()
	time.Sleep(time.Second)
	echo("after a reload")
}

// Invariant: a reload cuts neither an upgraded connection nor a response that
// is still being sent once the grace period ends.
func TestReloadKeepsOpenStreams(t *testing.T) {
	const outlive = 12 * time.Second
	release := make(chan struct{})
	f, reload := startEdge(t, caddyconfig.Options{}, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			io.WriteString(w, "first\n")
			w.(http.Flusher).Flush()
			<-release
			io.WriteString(w, "last\n")
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		io.Copy(conn, rw)
	})

	streams := map[string]*bufio.Reader{}
	for name, http2 := range map[string]bool{"HTTP/1.1": false, "HTTP/2.0": true} {
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", f.ports["a-https"]), nil)
		req.Host = "a.example"
		resp, err := httpsClient("a.example", http2).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.Proto != name {
			t.Fatalf("served over %s, want %s", resp.Proto, name)
		}
		streams[name] = bufio.NewReader(resp.Body)
		if line, err := streams[name].ReadString('\n'); line != "first\n" {
			t.Fatalf("%s: %q %v", name, line, err)
		}
	}
	ws, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", f.ports["a-http"]))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	io.WriteString(ws, "GET / HTTP/1.1\r\nHost: same.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	socket := bufio.NewReader(ws)
	resp, err := http.ReadResponse(socket, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}

	reload()
	time.Sleep(outlive)
	close(release)
	for name, stream := range streams {
		if line, err := stream.ReadString('\n'); line != "last\n" {
			t.Errorf("%s response cut by a reload: %q %v", name, line, err)
		}
	}
	ws.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(ws, "ping\n")
	if line, err := socket.ReadString('\n'); line != "ping\n" {
		t.Errorf("upgraded connection cut by a reload: %q %v", line, err)
	}
}
