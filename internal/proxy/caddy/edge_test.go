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
	"github.com/dvjn/node-lb/internal/proxy/gatewayapi"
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

// Invariant: default headers fill gaps in HTTPS responses of their Gateway, and
// change nothing else.
func TestDefaultResponseHeaders(t *testing.T) {
	f, reload := startEdge(t, caddyconfig.Options{},
		func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("If-None-Match") != "" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Referrer-Policy", "no-referrer")
		})

	f.adjust = func(s *gatewayapi.Snapshot) {
		s.Gateways[0].Annotations = map[string]string{gatewayapi.ResponseHeadersAnnotation: "X-Content-Type-Options: nosniff\nReferrer-Policy: strict-origin\n"}
	}
	reload()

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
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", f.ports["a-https"]), nil)
	req.Host = "a.example"
	req.Header.Set("If-None-Match", `"x"`)
	resp, err := httpsClient("a.example", false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotModified || resp.Header.Get("X-Content-Type-Options") != "" || resp.Header.Get("Referrer-Policy") != "" {
		t.Errorf("Not Modified = %d %v, want 304 without the default headers", resp.StatusCode, resp.Header)
	}
	if _, _, h := get(t, http.DefaultClient, f.ports["a-http"], "same.example", "/"); h.Get("X-Content-Type-Options") != "" {
		t.Error("a plain HTTP response got the default headers")
	}

	// c.example is another Gateway's, on the same port.
	other, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", f.ports["a-https"]), nil)
	other.Host = "c.example"
	resp, err = httpsClient("c.example", false).Do(other)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Content-Type-Options") != "" {
		t.Error("a Gateway's headers reached another Gateway on the port")
	}
}

// Invariant: a backend without an alternative stays in use after it breaks a
// connection, as an app does that refuses an upload early.
func TestOnlyBackendStaysInUse(t *testing.T) {
	f, _ := startEdge(t, caddyconfig.Options{}, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			panic(http.ErrAbortHandler)
		}
	})
	url := fmt.Sprintf("http://127.0.0.1:%d/", f.ports["a-http"])
	for _, want := range []struct {
		method string
		status int
	}{{http.MethodGet, 200}, {http.MethodPost, 502}, {http.MethodGet, 200}} {
		req, _ := http.NewRequest(want.method, url, strings.NewReader(""))
		req.Host = "a.example"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want.status {
			t.Errorf("%s = %d, want %d", want.method, resp.StatusCode, want.status)
		}
	}
}

// Invariant: a backend learns the client's address from nobody but the peer
// and the trusted proxies.
func TestClientAddressHeaders(t *testing.T) {
	sent := map[string]string{"X-Forwarded-For": "198.51.100.7", "X-Real-Ip": "203.0.113.9", "Forwarded": "for=203.0.113.9",
		"X-Forwarded-Port": "1", "True-Client-Ip": "203.0.113.9", "Cf-Connecting-Ip": "203.0.113.9"}
	forged := map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Real-Ip": "127.0.0.1"}
	for _, tc := range []struct {
		trusted []string
		want    map[string]string
	}{
		{nil, forged},
		{[]string{"192.0.2.1/32"}, forged},
		{[]string{"127.0.0.1/32"}, map[string]string{"X-Forwarded-For": "198.51.100.7, 127.0.0.1", "X-Real-Ip": "198.51.100.7",
			"Forwarded": "for=203.0.113.9", "X-Forwarded-Port": "1", "True-Client-Ip": "203.0.113.9", "Cf-Connecting-Ip": "203.0.113.9"}},
	} {
		f, _ := startEdge(t, caddyconfig.Options{TrustedProxies: tc.trusted},
			func(w http.ResponseWriter, r *http.Request) {
				for name := range sent {
					w.Header()["Got-"+name] = r.Header.Values(name)
				}
			})
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", f.ports["a-http"]), nil)
		req.Host = "same.example"
		for name, value := range sent {
			req.Header.Set(name, value)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for name := range sent {
			if got := strings.Join(resp.Header["Got-"+name], "|"); got != tc.want[name] {
				t.Errorf("trusting %v: backend got %s %q, want %q", tc.trusted, name, got, tc.want[name])
			}
		}
	}
}

// Invariant: a reload cuts neither an upgraded connection nor a response that
// is still being sent once the grace period ends.
func TestReloadKeepsOpenStreams(t *testing.T) {
	const outlive = 12 * time.Second
	release := make(chan struct{})
	f, reload := startEdge(t, caddyconfig.Options{StreamCloseDelay: time.Minute}, func(w http.ResponseWriter, r *http.Request) {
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
