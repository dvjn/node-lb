package caddy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

// startEdge serves handler behind same.example.
func startEdge(t *testing.T, edge caddyconfig.Options, handler http.HandlerFunc) *fixture {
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
	if err := c.Load(f.render(dataDir)); err != nil {
		t.Fatalf("load: %v", err)
	}
	return f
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
		f := startEdge(t, caddyconfig.Options{TrustedProxies: tc.trusted},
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
