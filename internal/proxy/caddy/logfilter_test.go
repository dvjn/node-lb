package caddy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
)

// Invariant: neither the access log nor Caddy's error log holds a secret a
// client or backend sent, and both keep the fields CrowdSec reads.
func TestLogsHoldNoSecrets(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the embedded Caddy")
	}
	f, _, dataDir := newFixture(t)
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://app.example/callback?code=s3cret")
		w.Header().Set("X-Session-Token", "s3cret")
		w.Header().Set("Www-Authenticate", `Basic realm="app"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer refusing.Close()
	f.upstreams = []string{fmt.Sprintf("127.0.0.1:%d", freePort(t)), strings.TrimPrefix(refusing.URL, "http://")}

	stderr, err := os.Create(t.TempDir() + "/stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	original, err := syscall.Dup(2)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(original)
	if err := syscall.Dup3(int(stderr.Fd()), 2, 0); err != nil {
		t.Fatal(err)
	}
	defer syscall.Dup3(original, 2, 0)

	c := &Runtime{}
	defer func() {
		if err := c.Stop(); err != nil {
			t.Errorf("stop: %v", err)
		}
	}()
	if err := c.Load(f.render(dataDir)); err != nil {
		t.Fatalf("load: %v", err)
	}

	const agent = "log-secrets-test"
	send := func(port int32, agent, target string, want int) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
		req.URL.Opaque = target
		req.Host = "same.example"
		req.Header.Set("User-Agent", agent)
		for _, name := range []string{"X-Custom-Api-Key", "Authorization", "Cookie"} {
			req.Header.Set(name, "s3cret")
		}
		req.Header.Set("Referer", "https://app.example/?token=s3cret")
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("port %d = %d, want %d", port, resp.StatusCode, want)
		}
	}
	const target, masked = "/a%2Fb/../login?token=s3cret&unlisted=s3cret&next=%2Fcb%3Fcode%3Ds3cret&a?b=s3cret", "/a%2Fb/../login?REDACTED"
	send(f.ports["b-http"], agent, target, http.StatusUnauthorized)
	send(f.ports["a-http"], agent, target, http.StatusBadGateway)
	disguised := map[string]string{
		"/lower%3ftoken=s3cret":    "/lower?REDACTED",
		"/upper%3Ftoken=s3cret":    "/upper?REDACTED",
		"/fragment#token=s3cret?a": "/fragment?REDACTED",
	}
	for target, masked := range disguised {
		send(f.ports["b-http"], agent+masked, target, http.StatusUnauthorized)
	}

	type entry struct {
		Logger  string `json:"logger"`
		Status  int    `json:"status"`
		Request struct {
			ClientIP string              `json:"client_ip"`
			Method   string              `json:"method"`
			Proto    string              `json:"proto"`
			Host     string              `json:"host"`
			URI      string              `json:"uri"`
			Headers  map[string][]string `json:"headers"`
		} `json:"request"`
		RespHeaders map[string][]string `json:"resp_headers"`
	}
	find := func(logger, agent string) (string, entry) {
		t.Helper()
		var found string
		var e entry
		waitUntil(t, "a line of "+logger, func() bool {
			raw, _ := os.ReadFile(stderr.Name())
			for _, line := range append(stdout(), strings.Split(string(raw), "\n")...) {
				e = entry{}
				if json.Unmarshal([]byte(line), &e) == nil && strings.HasPrefix(e.Logger, logger) && strings.Contains(line, agent) {
					found = line
					return true
				}
			}
			return false
		})
		return found, e
	}
	for logger, status := range map[string]int{
		"http.log.access.internal:80": http.StatusUnauthorized,
		"http.log.access.default:80":  http.StatusBadGateway,
		"http.log.error.default:80":   http.StatusBadGateway,
	} {
		line, e := find(logger, agent+`"`)
		if strings.Contains(line, "s3cret") {
			t.Errorf("%s holds a secret: %s", logger, line)
		}
		r := e.Request
		if e.Status != status || r.ClientIP != "127.0.0.1" || r.Method != http.MethodGet || r.Proto != "HTTP/1.1" || r.Host != "same.example" ||
			r.URI != masked || len(r.Headers["User-Agent"]) != 1 {
			t.Errorf("%s lacks a field CrowdSec reads: %s", logger, line)
		}
		if status == http.StatusUnauthorized && len(e.RespHeaders["Www-Authenticate"]) != 1 {
			t.Errorf("%s lacks Www-Authenticate: %s", logger, line)
		}
	}
	for target, masked := range disguised {
		if line, e := find("http.log.access.internal:80", agent+masked); e.Request.URI != masked || strings.Contains(line, "s3cret") {
			t.Errorf("%s is logged as %s", target, line)
		}
	}
	raw, _ := os.ReadFile(stderr.Name())
	if strings.Contains(string(raw), "s3cret") {
		t.Error("the proxy's own log holds a secret")
	}
}
