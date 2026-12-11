package caddy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

// fakeLAPI bans 127.0.0.1 in its startup decision stream. While failing,
// it answers every pull with 503.
type fakeLAPI struct {
	*httptest.Server
	pulls, failed atomic.Int32
	failing       atomic.Bool
	key           atomic.Value
}

func newFakeLAPI(t *testing.T) *fakeLAPI {
	l := &fakeLAPI{}
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/decisions/stream" {
			http.NotFound(w, r)
			return
		}
		l.key.Store(r.Header.Get("X-Api-Key"))
		if l.failing.Load() {
			l.failed.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		l.pulls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("startup") == "true" {
			fmt.Fprint(w, `{"new":[{"id":1,"duration":"1h","origin":"cscli","scenario":"manual","scope":"Ip","type":"ban","value":"127.0.0.1"}],"deleted":[]}`)
			return
		}
		fmt.Fprint(w, `{"new":[],"deleted":[]}`)
	}))
	t.Cleanup(l.Close)
	return l
}

// accessLines holds the access log lines written to stdout. Caddy keeps the
// stdout writer it opened first for the life of the process, so stdout is
// captured for the whole package.
var accessLines struct {
	sync.Mutex
	lines []string
}

func TestMain(m *testing.M) {
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	original := os.Stdout
	os.Stdout = w
	done := make(chan struct{})
	go func() {
		defer close(done)
		scanner := bufio.NewScanner(r)
		scanner.Buffer(nil, 1<<20)
		for scanner.Scan() {
			line := scanner.Text()
			var entry accessLine
			if json.Unmarshal([]byte(line), &entry) == nil && strings.HasPrefix(entry.Logger, caddyconfig.AccessLogger+".") {
				accessLines.Lock()
				accessLines.lines = append(accessLines.lines, line)
				accessLines.Unlock()
				continue
			}
			fmt.Fprintln(original, line)
		}
	}()
	code := m.Run()
	os.Stdout = original
	w.Close()
	<-done
	os.Exit(code)
}

func stdout() []string {
	accessLines.Lock()
	defer accessLines.Unlock()
	return append([]string(nil), accessLines.lines...)
}

func clientFrom(ip string) *http.Client {
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: 2 * time.Second}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: dialer.DialContext}}
}

func waitUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// post sends size bytes to same.example on port.
func post(t *testing.T, client *http.Client, port int32, size int) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/upload", port), bytes.NewReader(make([]byte, size)))
	req.Host = "same.example"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %d bytes on %d: %v", size, port, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func closedURL(t *testing.T) string {
	return fmt.Sprintf("http://127.0.0.1:%d", freePort(t))
}

type accessLine struct {
	Logger  string `json:"logger"`
	Status  int    `json:"status"`
	Request struct {
		ClientIP string `json:"client_ip"`
		Host     string `json:"host"`
		URI      string `json:"uri"`
	} `json:"request"`
}

// TestEmbeddedCaddyCrowdSec runs the bouncer against fake CrowdSec
// endpoints in the real Caddy: it bans on protected groups only, and fails
// open when the LAPI or AppSec cannot be reached.
func TestEmbeddedCaddyCrowdSec(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the embedded Caddy")
	}
	f, _, dataDir := newFixture(t)
	const key = "test-bouncer-key"
	t.Setenv("NODE_LB_TEST_CROWDSEC_KEY", key)
	lapi := newFakeLAPI(t)
	f.crowdsec = &caddyconfig.CrowdSec{APIURL: lapi.URL, APIKey: "{env.NODE_LB_TEST_CROWDSEC_KEY}", Groups: []string{"default"},
		PullInterval: 500 * time.Millisecond}

	c := &Runtime{}
	defer func() {
		if err := c.Stop(); err != nil {
			t.Errorf("stop: %v", err)
		}
	}()
	if err := c.Load(f.render(dataDir)); err != nil {
		t.Fatalf("load: %v", err)
	}
	banned, other := clientFrom("127.0.0.1"), clientFrom("127.0.0.2")

	t.Run("a banned client is refused on protected groups only", func(t *testing.T) {
		deadline := time.Now().Add(10 * time.Second)
		for {
			code, _, _ := get(t, banned, f.ports["a-http"], "same.example", "/banned")
			if code == http.StatusForbidden {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the banned client still gets %d on the protected group", code)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if got, _ := lapi.key.Load().(string); got != key {
			t.Errorf("the LAPI saw key %q, want the placeholder's value", got)
		}
		if code, body, _ := get(t, banned, f.ports["b-http"], "same.example", "/open"); code != 200 || !strings.HasPrefix(body, "up2") {
			t.Errorf("banned client on the unprotected group = %d %q, want up2", code, body)
		}
		if code, body, _ := get(t, other, f.ports["a-http"], "same.example", "/"); code != 200 || !strings.HasPrefix(body, "up1") {
			t.Errorf("another client on the protected group = %d %q, want up1", code, body)
		}
	})

	t.Run("each request is one JSON access log line on stdout", func(t *testing.T) {
		want := map[string]bool{"http.log.access.default:80 403 /banned": false, "http.log.access.internal:80 200 /open": false}
		seen := func() bool {
			for _, line := range stdout() {
				var entry accessLine
				json.Unmarshal([]byte(line), &entry)
				if entry.Request.ClientIP == "127.0.0.1" && entry.Request.Host == "same.example" {
					k := fmt.Sprintf("%s %d %s", entry.Logger, entry.Status, entry.Request.URI)
					if _, ok := want[k]; ok {
						want[k] = true
					}
				}
			}
			for _, ok := range want {
				if !ok {
					return false
				}
			}
			return true
		}
		for deadline := time.Now().Add(5 * time.Second); !seen() && time.Now().Before(deadline); {
			time.Sleep(100 * time.Millisecond)
		}
		for k, ok := range want {
			if !ok {
				t.Errorf("no access log line %q", k)
			}
		}
	})

	t.Run("a LAPI that fails or stops after startup keeps serving", func(t *testing.T) {
		waitUntil(t, "two periodic pulls after the startup pull", func() bool { return lapi.pulls.Load() >= 3 })
		check := func(when string) {
			t.Helper()
			if code, _, _ := get(t, other, f.ports["a-http"], "same.example", "/"); code != 200 {
				t.Errorf("another client %s = %d, want 200", when, code)
			}
			if code, _, _ := get(t, banned, f.ports["a-http"], "same.example", "/"); code != http.StatusForbidden {
				t.Errorf("the banned client %s = %d, want the last known ban to hold", when, code)
			}
		}
		lapi.failing.Store(true)
		waitUntil(t, "two failed periodic pulls", func() bool { return lapi.failed.Load() >= 2 })
		check("while the LAPI answers 503")
		lapi.Close()
		time.Sleep(1500 * time.Millisecond)
		check("after the LAPI stopped for three pull intervals")
	})

	t.Run("a config loaded while CrowdSec is unreachable serves", func(t *testing.T) {
		f.crowdsec = &caddyconfig.CrowdSec{APIURL: closedURL(t), APIKey: key, AppSecURL: closedURL(t), Groups: []string{"default"}}
		if err := c.Load(f.render(dataDir)); err != nil {
			t.Fatalf("load with CrowdSec down: %v", err)
		}
		start := time.Now()
		if code, body, _ := get(t, banned, f.ports["a-http"], "same.example", "/"); code != 200 || !strings.HasPrefix(body, "up1") {
			t.Errorf("protected group with the LAPI and AppSec down = %d %q, want up1", code, body)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("the request took %s with CrowdSec down", took)
		}
		if code, body := post(t, banned, f.ports["a-http"], 3<<20); code != 200 || body != "up1 same.example 3145728" {
			t.Errorf("a 3 MiB POST with AppSec down = %d %q, want the whole body upstream", code, body)
		}
	})

	t.Run("AppSec blocks on protected groups only", func(t *testing.T) {
		var largestBody atomic.Int64
		appsec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, _ := io.Copy(io.Discard, r.Body)
			if n > largestBody.Load() {
				largestBody.Store(n)
			}
			if r.Header.Get("X-Crowdsec-Appsec-Api-Key") != key {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if strings.Contains(r.Header.Get("X-Crowdsec-Appsec-Uri"), "attack") {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"action":"ban","http_status":403}`)
				return
			}
			fmt.Fprint(w, `{"action":"allow","http_status":200}`)
		}))
		defer appsec.Close()
		f.crowdsec = &caddyconfig.CrowdSec{APIURL: closedURL(t), APIKey: key, AppSecURL: appsec.URL, Groups: []string{"default"}}
		if err := c.Load(f.render(dataDir)); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := get(t, other, f.ports["a-http"], "same.example", "/?q=attack"); code != http.StatusForbidden {
			t.Errorf("AppSec-blocked request on the protected group = %d, want 403", code)
		}
		if code, _, _ := get(t, other, f.ports["a-http"], "same.example", "/fine"); code != 200 {
			t.Errorf("AppSec-allowed request on the protected group = %d, want 200", code)
		}
		if code, _, _ := get(t, other, f.ports["b-http"], "same.example", "/?q=attack"); code != 200 {
			t.Errorf("the same request on the unprotected group = %d, want 200", code)
		}
		if code, body := post(t, other, f.ports["a-http"], 3<<20); code != 200 || body != "up1 same.example 3145728" {
			t.Errorf("a 3 MiB POST on the protected group = %d %q, want the whole body upstream", code, body)
		}
		if n := largestBody.Load(); n != caddyconfig.AppSecMaxBodyBytes {
			t.Errorf("AppSec received a %d byte body, want the %d byte cap", n, caddyconfig.AppSecMaxBodyBytes)
		}
	})
}
