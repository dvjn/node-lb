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
	send := func(port int32, query string, want int) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/a%%2Fb/../login?%s", port, query), nil)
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
	secrets := "ApiKey=s3cret&q=1%27%20OR%201=1&keyword=kept&code=s3cret&X-Amz-Signature=s3cret&access_token=s3cret%26&auth[key]=s3cret&id_token_hint=s3cret"
	masked := "/a%2Fb/../login?ApiKey=REDACTED&q=1%27%20OR%201=1&keyword=kept&code=REDACTED&X-Amz-Signature=REDACTED&access_token=REDACTED&auth[key]=REDACTED&id_token_hint=REDACTED"
	send(f.ports["b-http"], secrets, http.StatusUnauthorized)
	send(f.ports["a-http"], secrets, http.StatusBadGateway)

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
	find := func(logger string) (string, entry) {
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
		line, e := find(logger)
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
	raw, _ := os.ReadFile(stderr.Name())
	if strings.Contains(string(raw), "s3cret") {
		t.Error("the proxy's own log holds a secret")
	}
}
