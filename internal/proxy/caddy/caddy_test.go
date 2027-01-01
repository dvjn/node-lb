package caddy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/dvjn/node-lb/internal/domain"
	"github.com/dvjn/node-lb/internal/endpoints"
	"github.com/dvjn/node-lb/internal/proxy"
	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
	"github.com/dvjn/node-lb/internal/proxy/gatewayapi"
)

func TestLoadSkipsIdenticalConfigs(t *testing.T) {
	var loads int
	c := &Runtime{load: func([]byte) error { loads++; return nil }}
	if c.Ready(nil) == nil {
		t.Fatal("ready before the first load")
	}
	for _, cfg := range []string{"a", "a", "b", "b", "a"} {
		if err := c.Load([]byte(cfg)); err != nil {
			t.Fatal(err)
		}
	}
	if loads != 3 {
		t.Errorf("loads = %d, want 3 (identical bytes skipped)", loads)
	}
	if err := c.Ready(nil); err != nil {
		t.Errorf("not ready after a load: %v", err)
	}
}

func TestFailedLoadKeepsTheLastConfig(t *testing.T) {
	fail := false
	var loads int
	c := &Runtime{load: func([]byte) error {
		if fail {
			return errors.New("rejected")
		}
		loads++
		return nil
	}}
	if err := c.Load([]byte("a")); err != nil {
		t.Fatal(err)
	}
	fail = true
	if err := c.Load([]byte("b")); err == nil {
		t.Fatal("a rejected config reported success")
	}
	fail = false
	if err := c.Load([]byte("b")); err != nil || loads != 2 {
		t.Errorf("a config that failed once was not retried: loads %d err %v", loads, err)
	}
}

type fixture struct {
	t         *testing.T
	upstreams []string
	secrets   map[string]corev1.Secret
	ports     map[string]int32
	crowdsec  *caddyconfig.CrowdSec
	edge      caddyconfig.Options
	// adjust, when set, changes what the cluster holds.
	adjust func(*gatewayapi.Snapshot)
}

// newFixture isolates Caddy's home and starts two upstreams that echo their
// name and the request host.
func newFixture(t *testing.T) (f *fixture, home, dataDir string) {
	t.Helper()
	home, dataDir = t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", home+"/data")
	t.Setenv("XDG_CONFIG_HOME", home+"/config")
	t.Setenv("XDG_CACHE_HOME", home+"/cache")
	t.Chdir(home)

	f = &fixture{t: t, secrets: map[string]corev1.Secret{}, ports: map[string]int32{}}
	for i := range 2 {
		name := fmt.Sprintf("up%d", i+1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, _ := io.Copy(io.Discard, r.Body)
			fmt.Fprintf(w, "%s %s %d", name, r.Host, n)
		}))
		t.Cleanup(server.Close)
		f.upstreams = append(f.upstreams, strings.TrimPrefix(server.URL, "http://"))
	}
	for _, name := range []string{"a-http", "a-https", "b-http", "b-https"} {
		f.ports[name] = freePort(t)
	}
	f.setCertificate("a-tls", "a.example", 1)
	f.setCertificate("b-tls", "b.example", 2)
	f.setCertificate("wild-tls", "*.wild.example", 3)
	f.setCertificate("c-tls", "c.example", 4)
	return f, home, dataDir
}

var lastPort = 10000 + mathrand.IntN(10000)

// freePort stays below the ephemeral ports, which the tests' own connections
// could take before Caddy listens.
func freePort(t *testing.T) int32 {
	t.Helper()
	for range 1000 {
		lastPort++
		if l, err := net.Listen("tcp", fmt.Sprintf(":%d", lastPort)); err == nil {
			l.Close()
			return int32(lastPort)
		}
	}
	t.Fatal("no free port")
	return 0
}

func certificate(t *testing.T, host string, serial int64) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func (f *fixture) setCertificate(name, host string, serial int64) {
	cert, key := certificate(f.t, host, serial)
	f.secrets[name] = corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name}, Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{corev1.TLSCertKey: cert, corev1.TLSPrivateKeyKey: key}}
}

func (f *fixture) render(dataDir string) []byte {
	f.t.Helper()
	gw := func(name, group string, age int, listeners ...gatewayv1.Listener) gatewayv1.Gateway {
		g := gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name, CreationTimestamp: metav1.NewTime(time.Unix(int64(age), 0))},
			Spec: gatewayv1.GatewaySpec{GatewayClassName: "node-lb", Listeners: listeners,
				Infrastructure: &gatewayv1.GatewayInfrastructure{Labels: map[gatewayv1.LabelKey]gatewayv1.LabelValue{domain.GroupLabel: gatewayv1.LabelValue(group)}}}}
		return g
	}
	listener := func(name string, protocol gatewayv1.ProtocolType, port int32, host, secret string) gatewayv1.Listener {
		l := gatewayv1.Listener{Name: gatewayv1.SectionName(name), Protocol: protocol, Port: port}
		if host != "" {
			l.Hostname = ptr.To(gatewayv1.Hostname(host))
		}
		if secret != "" {
			l.TLS = &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: gatewayv1.ObjectName(secret)}}}
		}
		return l
	}
	route := func(name string, hosts []string, parent string, rules ...gatewayv1.HTTPRouteRule) gatewayv1.HTTPRoute {
		r := gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name}}
		r.Spec.ParentRefs = []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(parent)}}
		for _, h := range hosts {
			r.Spec.Hostnames = append(r.Spec.Hostnames, gatewayv1.Hostname(h))
		}
		r.Spec.Rules = rules
		return r
	}
	to := func(name string, weight int32) gatewayv1.HTTPRouteRule {
		return gatewayv1.HTTPRouteRule{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{Weight: ptr.To(weight),
			BackendObjectReference: gatewayv1.BackendObjectReference{Name: gatewayv1.ObjectName(name), Port: ptr.To(int32(80))}}}}}
	}
	redirect := gatewayv1.HTTPRouteRule{Filters: []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterRequestRedirect,
		RequestRedirect: &gatewayv1.HTTPRequestRedirectFilter{Scheme: ptr.To("https"), StatusCode: ptr.To(301)}}}}

	var services []corev1.Service
	var slices []discoveryv1.EndpointSlice
	addBackend := func(name string, addrs ...string) {
		services = append(services, corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name},
			Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 80}}}})
		for i, raw := range addrs {
			addr := netip.MustParseAddrPort(raw)
			slices = append(slices, discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: fmt.Sprintf("%s-%d", name, i),
					Labels: map[string]string{endpoints.ServiceNameLabel: name}},
				AddressType: discoveryv1.AddressTypeIPv4,
				Ports:       []discoveryv1.EndpointPort{{Name: ptr.To("http"), Port: ptr.To(int32(addr.Port()))}},
				Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{addr.Addr().String()}}},
			})
		}
	}
	addBackend("pool", f.upstreams...)
	addBackend("a", f.upstreams[0])
	addBackend("b", f.upstreams[1])

	var secrets []corev1.Secret
	for _, s := range f.secrets {
		secrets = append(secrets, s)
	}
	snapshot := gatewayapi.Snapshot{
		GatewayClasses: []gatewayv1.GatewayClass{{ObjectMeta: metav1.ObjectMeta{Name: "node-lb"},
			Spec: gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.DefaultControllerName}}},
		Gateways: []gatewayv1.Gateway{
			gw("a", "default", 0,
				listener("http", gatewayv1.HTTPProtocolType, 80, "", ""),
				listener("https", gatewayv1.HTTPSProtocolType, 443, "a.example", "a-tls"),
				listener("wild", gatewayv1.HTTPSProtocolType, 443, "*.wild.example", "wild-tls")),
			gw("c", "default", 2, listener("https", gatewayv1.HTTPSProtocolType, 443, "c.example", "c-tls")),
			gw("b", "internal", 1,
				listener("http", gatewayv1.HTTPProtocolType, 80, "", ""),
				listener("https", gatewayv1.HTTPSProtocolType, 443, "b.example", "b-tls")),
		},
		HTTPRoutes: []gatewayv1.HTTPRoute{
			route("rr", []string{"rr.example"}, "a", to("pool", 1)),
			route("same-a", []string{"same.example"}, "a", to("a", 1)),
			route("same-b", []string{"same.example"}, "b", to("b", 1)),
			route("only-a", []string{"only-a.example", "a.example", "x.wild.example"}, "a", to("a", 1)),
			route("only-b", []string{"b.example"}, "b", to("b", 1)),
			route("only-c", []string{"c.example", "zzz.wild.example"}, "c", to("b", 1)),
			route("redirect", []string{"redirect.example"}, "a", redirect),
			route("weighted", []string{"weighted.example"}, "a", gatewayv1.HTTPRouteRule{BackendRefs: append(to("a", 1).BackendRefs, to("b", 3).BackendRefs...)}),
			route("broken", []string{"broken.example"}, "a", to("absent", 1)),
		},
		Services:       services,
		EndpointSlices: slices,
		Secrets:        secrets,
	}
	if f.adjust != nil {
		f.adjust(&snapshot)
	}
	m := gatewayapi.Resolve(snapshot, gatewayapi.Options{ControllerName: gatewayapi.DefaultControllerName})
	ports := proxy.PortMap{
		"default":  {80: f.ports["a-http"], 443: f.ports["a-https"]},
		"internal": {80: f.ports["b-http"], 443: f.ports["b-https"]},
	}
	opts := f.edge
	opts.DataDir, opts.CrowdSec = dataDir, f.crowdsec
	cfg, err := caddyconfig.Render(m.Plan(), ports, opts)
	if err != nil {
		f.t.Fatal(err)
	}
	return cfg
}

func get(t *testing.T, client *http.Client, port int32, host, path string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
	req.Host = host
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s%s on %d: %v", host, path, port, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

func handshake(port int32, sni string) (*x509.Certificate, error) {
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0], nil
}

// TestEmbeddedCaddy loads rendered configs into the real, process-wide Caddy.
func TestEmbeddedCaddy(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the embedded Caddy")
	}
	f, home, dataDir := newFixture(t)

	c := &Runtime{}
	defer func() {
		if err := c.Stop(); err != nil {
			t.Errorf("stop: %v", err)
		}
	}()
	if err := c.Load(f.render(dataDir)); err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := c.Ready(nil); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxConnsPerHost: 1},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	t.Run("round robin per request on one connection", func(t *testing.T) {
		seen := map[string]int{}
		reused := 0
		for i := range 10 {
			req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", f.ports["a-http"]), nil)
			req.Host = "rr.example"
			req = req.WithContext(httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) {
					if info.Reused {
						reused++
					}
				}}))
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			seen[strings.Fields(string(body))[0]]++
			if i == 0 && resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
		}
		if seen["up1"] != 5 || seen["up2"] != 5 || reused != 9 {
			t.Errorf("backends %v over %d reused connections, want 5 each over 9", seen, reused)
		}
	})

	t.Run("groups are isolated by port", func(t *testing.T) {
		if code, body, _ := get(t, client, f.ports["a-http"], "same.example", "/"); code != 200 || !strings.HasPrefix(body, "up1") {
			t.Errorf("same.example on A = %d %q, want up1", code, body)
		}
		if code, body, _ := get(t, client, f.ports["b-http"], "same.example", "/"); code != 200 || !strings.HasPrefix(body, "up2") {
			t.Errorf("same.example on B = %d %q, want up2", code, body)
		}
		if code, _, _ := get(t, client, f.ports["b-http"], "only-a.example", "/"); code != 404 {
			t.Errorf("A's hostname on B's port = %d, want 404", code)
		}
	})

	t.Run("redirect, weighted and broken rules", func(t *testing.T) {
		code, _, header := get(t, client, f.ports["a-http"], "redirect.example", "/p?q=1")
		if code != 301 || header.Get("Location") != "https://redirect.example/p?q=1" {
			t.Errorf("redirect = %d %q", code, header.Get("Location"))
		}
		counts := map[string]int{}
		for range 8 {
			_, body, _ := get(t, client, f.ports["a-http"], "weighted.example", "/")
			counts[strings.Fields(body)[0]]++
		}
		if counts["up1"] != 2 || counts["up2"] != 6 {
			t.Errorf("weighted 1:3 over 8 requests = %v", counts)
		}
		if code, _, _ := get(t, client, f.ports["a-http"], "broken.example", "/"); code != 500 {
			t.Errorf("rule without endpoints = %d, want 500", code)
		}
	})

	t.Run("certificates are selected per group", func(t *testing.T) {
		cert, err := handshake(f.ports["a-https"], "a.example")
		if err != nil || cert.Subject.CommonName != "a.example" {
			t.Fatalf("A's https with SNI a.example: %v %v", cert, err)
		}
		if cert, err := handshake(f.ports["a-https"], "x.wild.example"); err != nil || cert.SerialNumber.Int64() != 3 {
			t.Errorf("wildcard listener: %v %v", cert, err)
		}
		if cert, err := handshake(f.ports["b-https"], "a.example"); err == nil && cert.Subject.CommonName != "b.example" {
			t.Errorf("B's port presented %s for A's SNI", cert.Subject.CommonName)
		}
		if cert, err := handshake(f.ports["a-https"], "b.example"); err == nil && cert.Subject.CommonName == "b.example" {
			t.Error("A's port presented B's certificate")
		}
		if cert, err := handshake(f.ports["b-https"], "b.example"); err != nil || cert.Subject.CommonName != "b.example" {
			t.Errorf("B's https with SNI b.example: %v %v", cert, err)
		}
		tlsClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "a.example", InsecureSkipVerify: true}}}
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", f.ports["a-https"]), nil)
		req.Host = "a.example"
		resp, err := tlsClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.HasPrefix(string(body), "up1") {
			t.Errorf("https a.example = %d %q", resp.StatusCode, body)
		}
	})

	httpsGet := func(t *testing.T, sni, host string) (int, string) {
		t.Helper()
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true}}}
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", f.ports["a-https"]), nil)
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("https SNI %s Host %s: %v", sni, host, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	t.Run("a merged HTTPS server refuses one listener's SNI with another's Host", func(t *testing.T) {
		if code, body := httpsGet(t, "c.example", "c.example"); code != 200 || !strings.HasPrefix(body, "up2") {
			t.Fatalf("Gateway c's own hostname = %d %q, want up2", code, body)
		}
		if code, body := httpsGet(t, "a.example", "c.example"); code != http.StatusMisdirectedRequest {
			t.Errorf("SNI a.example with Host c.example = %d %q, want 421", code, body)
		}
	})

	t.Run("a merged group never serves a route through another Gateway's listener", func(t *testing.T) {
		if code, body := httpsGet(t, "zzz.wild.example", "zzz.wild.example"); code != 404 {
			t.Errorf("a hostname only Gateway c's route names, sent through Gateway a's *.wild.example listener = %d %q, want 404, not Gateway c's backend", code, body)
		}
		if code, body := httpsGet(t, "x.wild.example", "x.wild.example"); code != 200 || !strings.HasPrefix(body, "up1") {
			t.Errorf("Gateway a's own route through its wildcard listener = %d %q, want up1", code, body)
		}
	})

	t.Run("a rotated certificate is served after reload", func(t *testing.T) {
		f.setCertificate("a-tls", "a.example", 42)
		if err := c.Load(f.render(dataDir)); err != nil {
			t.Fatal(err)
		}
		if cert, err := handshake(f.ports["a-https"], "a.example"); err != nil || cert.SerialNumber.Int64() != 42 {
			t.Errorf("after rotation: %v %v, want serial 42", cert, err)
		}
	})

	t.Run("no admin listener and no files outside the data directory", func(t *testing.T) {
		if conn, err := net.DialTimeout("tcp", "127.0.0.1:2019", time.Second); err == nil {
			conn.Close()
			t.Error("something listens on the admin port 2019")
		}
		entries, err := os.ReadDir(home)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			t.Errorf("Caddy wrote %s outside the data directory", entry.Name())
		}
	})
}
