package caddyconfig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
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
	"github.com/dvjn/node-lb/internal/proxy/gatewayapi"
)

var update = flag.Bool("update", false, "rewrite golden files")

var (
	options      = gatewayapi.Options{ControllerName: gatewayapi.DefaultControllerName}
	proxyOptions = proxy.Options{Namespace: "node-lb-system"}
)

var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func class() gatewayv1.GatewayClass {
	return gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "node-lb"},
		Spec: gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.DefaultControllerName}}
}

func listener(name string, protocol gatewayv1.ProtocolType, port int32, hostname, secret string) gatewayv1.Listener {
	l := gatewayv1.Listener{Name: gatewayv1.SectionName(name), Port: port, Protocol: protocol}
	if hostname != "" {
		l.Hostname = ptr.To(gatewayv1.Hostname(hostname))
	}
	if secret != "" {
		l.TLS = &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: gatewayv1.ObjectName(secret)}}}
	}
	return l
}

func gw(name, group string, age int, listeners ...gatewayv1.Listener) gatewayv1.Gateway {
	g := gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name, CreationTimestamp: metav1.NewTime(epoch.Add(time.Duration(age) * time.Second))},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "node-lb", Listeners: listeners},
	}
	if group != "" {
		g.Spec.Infrastructure = &gatewayv1.GatewayInfrastructure{Labels: map[gatewayv1.LabelKey]gatewayv1.LabelValue{domain.GroupLabel: gatewayv1.LabelValue(group)}}
	}
	return g
}

func httpRoute(name string, age int, hostnames []string, parents []string, rules ...gatewayv1.HTTPRouteRule) gatewayv1.HTTPRoute {
	r := gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name, CreationTimestamp: metav1.NewTime(epoch.Add(time.Duration(age) * time.Second))}}
	for _, h := range hostnames {
		r.Spec.Hostnames = append(r.Spec.Hostnames, gatewayv1.Hostname(h))
	}
	for _, p := range parents {
		gatewayName, sectionName, hasSection := strings.Cut(p, "/")
		ref := gatewayv1.ParentReference{Name: gatewayv1.ObjectName(gatewayName)}
		if hasSection {
			ref.SectionName = ptr.To(gatewayv1.SectionName(sectionName))
		}
		r.Spec.ParentRefs = append(r.Spec.ParentRefs, ref)
	}
	r.Spec.Rules = rules
	return r
}

func toBackend(name string, weight int32) gatewayv1.HTTPBackendRef {
	return gatewayv1.HTTPBackendRef{BackendRef: gatewayv1.BackendRef{Weight: ptr.To(weight), BackendObjectReference: gatewayv1.BackendObjectReference{
		Name: gatewayv1.ObjectName(name), Port: ptr.To(int32(80))}}}
}

func rule(pathType gatewayv1.PathMatchType, path string, backends ...gatewayv1.HTTPBackendRef) gatewayv1.HTTPRouteRule {
	r := gatewayv1.HTTPRouteRule{BackendRefs: backends}
	if path != "" {
		r.Matches = []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr.To(pathType), Value: ptr.To(path)}}}
	}
	return r
}

func redirectRule() gatewayv1.HTTPRouteRule {
	return gatewayv1.HTTPRouteRule{Filters: []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterRequestRedirect,
		RequestRedirect: &gatewayv1.HTTPRequestRedirectFilter{Scheme: ptr.To("https"), StatusCode: ptr.To(301)}}}}
}

func backendObjects(name string, addresses ...string) (corev1.Service, discoveryv1.EndpointSlice) {
	svc := corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 80}}}}
	s := discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: "apps", Name: name, Labels: map[string]string{endpoints.ServiceNameLabel: name}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: ptr.To("http"), Port: ptr.To(int32(8080))}},
	}
	for _, a := range addresses {
		s.Endpoints = append(s.Endpoints, discoveryv1.Endpoint{Addresses: []string{a}})
	}
	return svc, s
}

func tlsSecret(t *testing.T, name string, hosts ...string) corev1.Secret {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	return corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name}, Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		}}
}

// scenario resolves a snapshot, allocates ports as the leader would and
// replaces generated PEM with stable text so golden files stay fixed.
func scenario(t *testing.T, s gatewayapi.Snapshot) (proxy.Plan, proxy.PortMap) {
	t.Helper()
	s.GatewayClasses = []gatewayv1.GatewayClass{class()}
	m := gatewayapi.Resolve(s, options)
	plan := m.Plan()
	ports, _ := proxy.AllocatePorts(plan, nil, proxyOptions)
	for _, group := range plan.Groups {
		for _, server := range group.Servers {
			for _, host := range server.Hosts {
				if c := host.Certificate; c != nil {
					c.Cert = []byte("CERT " + c.Tag)
					c.Key = []byte("KEY " + c.Tag)
				}
			}
		}
	}
	return plan, ports
}

func goldenScenarios(t *testing.T) map[string]gatewayapi.Snapshot {
	web, webSlice := backendObjects("web", "10.0.0.2", "10.0.0.1")
	api, apiSlice := backendObjects("api", "10.0.1.1")
	empty, emptySlice := backendObjects("empty")
	backends := func(s gatewayapi.Snapshot) gatewayapi.Snapshot {
		s.Services = []corev1.Service{web, api, empty}
		s.EndpointSlices = []discoveryv1.EndpointSlice{webSlice, apiSlice, emptySlice}
		return s
	}
	return map[string]gatewayapi.Snapshot{
		"http-https-redirect": backends(gatewayapi.Snapshot{
			Gateways: []gatewayv1.Gateway{gw("site", "", 0,
				listener("http", gatewayv1.HTTPProtocolType, 80, "app.example", ""),
				listener("https", gatewayv1.HTTPSProtocolType, 443, "app.example", "app-tls"))},
			Secrets: []corev1.Secret{tlsSecret(t, "app-tls", "app.example")},
			HTTPRoutes: []gatewayv1.HTTPRoute{
				httpRoute("to-https", 0, nil, []string{"site/http"}, redirectRule()),
				httpRoute("app", 0, nil, []string{"site/https"}, rule("", "", toBackend("web", 1))),
			},
		}),
		"groups-isolated": backends(gatewayapi.Snapshot{
			Gateways: []gatewayv1.Gateway{
				gw("a", "", 0, listener("https", gatewayv1.HTTPSProtocolType, 443, "same.example", "a-tls")),
				gw("b", "internal", 1, listener("https", gatewayv1.HTTPSProtocolType, 443, "same.example", "b-tls")),
			},
			Secrets: []corev1.Secret{tlsSecret(t, "a-tls", "same.example"), tlsSecret(t, "b-tls", "same.example")},
			HTTPRoutes: []gatewayv1.HTTPRoute{
				httpRoute("to-a", 0, nil, []string{"a"}, rule("", "", toBackend("web", 1))),
				httpRoute("to-b", 0, nil, []string{"b"}, rule("", "", toBackend("api", 1))),
			},
		}),
		"shared-port-listeners": backends(gatewayapi.Snapshot{
			Gateways: []gatewayv1.Gateway{
				gw("one", "", 0,
					listener("wild", gatewayv1.HTTPProtocolType, 80, "*.example", ""),
					listener("exact", gatewayv1.HTTPProtocolType, 80, "api.example", "")),
				gw("two", "", 1, listener("shop", gatewayv1.HTTPProtocolType, 80, "shop.test", "")),
				gw("shadowed", "", 2, listener("any", gatewayv1.HTTPProtocolType, 80, "", "")),
			},
			HTTPRoutes: []gatewayv1.HTTPRoute{
				httpRoute("wild", 0, nil, []string{"one/wild"}, rule("", "", toBackend("api", 1))),
				httpRoute("api", 0, nil, []string{"one/exact"}, rule("", "", toBackend("web", 1))),
				httpRoute("shop", 0, nil, []string{"two"}, rule(gatewayv1.PathMatchPathPrefix, "/cart", toBackend("web", 1))),
				httpRoute("catch-all", 0, nil, []string{"shadowed"}, rule("", "", toBackend("empty", 1))),
			},
		}),
		"precedence": backends(gatewayapi.Snapshot{
			Gateways: []gatewayv1.Gateway{gw("site", "", 0, listener("http", gatewayv1.HTTPProtocolType, 80, "", ""))},
			HTTPRoutes: []gatewayv1.HTTPRoute{
				httpRoute("newer", 5, []string{"app.example"}, []string{"site"}, rule(gatewayv1.PathMatchPathPrefix, "/api", toBackend("web", 1))),
				httpRoute("older", 1, []string{"app.example"}, []string{"site"},
					rule(gatewayv1.PathMatchPathPrefix, "/api", toBackend("api", 1)),
					rule(gatewayv1.PathMatchExact, "/api/v1.json", toBackend("api", 1)),
					rule(gatewayv1.PathMatchPathPrefix, "/api/long/", toBackend("api", 1))),
				httpRoute("wild", 0, []string{"*.example"}, []string{"site"}, rule("", "", toBackend("web", 1))),
				httpRoute("any", 0, nil, []string{"site"}, rule("", "", toBackend("web", 1))),
			},
		}),
		"backends": backends(gatewayapi.Snapshot{
			Gateways: []gatewayv1.Gateway{gw("site", "", 0, listener("http", gatewayv1.HTTPProtocolType, 80, "", ""))},
			HTTPRoutes: []gatewayv1.HTTPRoute{
				httpRoute("weighted", 0, []string{"weighted.example"}, []string{"site"}, rule("", "", toBackend("web", 1), toBackend("api", 3))),
				httpRoute("none", 0, []string{"none.example"}, []string{"site"}, rule("", "", toBackend("empty", 1))),
				httpRoute("missing", 0, []string{"missing.example"}, []string{"site"}, rule("", "", toBackend("absent", 1))),
			},
		}),
	}
}

var crowdSecGoldens = map[string]struct {
	scenario string
	crowdSec CrowdSec
}{
	"crowdsec-one-group": {"groups-isolated", CrowdSec{APIURL: "http://crowdsec.crowdsec:8080",
		APIKey: "{env.CROWDSEC_API_KEY}", Groups: []string{"internal"}}},
	"crowdsec-appsec": {"http-https-redirect", CrowdSec{APIURL: "http://crowdsec.crowdsec:8080",
		APIKey: "{env.NODE_LB_PROXY_CROWDSEC_API_KEY}", PullInterval: 15 * time.Second, AppSecURL: "http://crowdsec-appsec.crowdsec:7422", Groups: []string{"default"}}},
}

func TestRenderGolden(t *testing.T) {
	scenarios := goldenScenarios(t)
	for name, snapshot := range scenarios {
		t.Run(name, func(t *testing.T) {
			m, ports := scenario(t, snapshot)
			got, err := Render(m, ports, Options{DataDir: "/var/lib/node-lb-proxy"})
			if err != nil {
				t.Fatal(err)
			}
			checkGolden(t, name, got)
		})
	}
	t.Run("edge", func(t *testing.T) {
		m, ports := scenario(t, scenarios["http-https-redirect"])
		got, err := Render(m, ports, Options{DataDir: "/var/lib/node-lb-proxy",
			TrustedProxies:   []string{"192.0.2.1/32"},
			StreamCloseDelay: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		checkGolden(t, "edge", got)
	})
	for name, golden := range crowdSecGoldens {
		t.Run(name, func(t *testing.T) {
			m, ports := scenario(t, scenarios[golden.scenario])
			got, err := Render(m, ports, Options{DataDir: "/var/lib/node-lb-proxy", CrowdSec: &golden.crowdSec})
			if err != nil {
				t.Fatal(err)
			}
			checkGolden(t, name, got)
		})
	}
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	var indented bytes.Buffer
	if err := json.Indent(&indented, got, "", "  "); err != nil {
		t.Fatal(err)
	}
	indented.WriteByte('\n')
	path := filepath.Join("testdata", name+".json")
	if *update {
		if err := os.WriteFile(path, indented.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(indented.Bytes(), want) {
		t.Errorf("render differs from %s (run with -update to accept):\n%s", path, indented.String())
	}
}

// Invariant: the bouncer changes nothing but its own app and a first route
// on the protected groups' servers.
func TestRenderBouncesOnlyProtectedGroups(t *testing.T) {
	for name, snapshot := range goldenScenarios(t) {
		for _, appSec := range []string{"", "http://appsec:7422"} {
			m, ports := scenario(t, snapshot)
			plainRaw, err := Render(m, ports, Options{DataDir: "/data"})
			if err != nil {
				t.Fatal(err)
			}
			cs := &CrowdSec{APIURL: "http://lapi:8080", APIKey: "{env.KEY}", AppSecURL: appSec, Groups: []string{"internal", "absent"}}
			bouncedRaw, err := Render(m, ports, Options{DataDir: "/data", CrowdSec: cs})
			if err != nil {
				t.Fatal(err)
			}
			var plain, bounced map[string]any
			json.Unmarshal(plainRaw, &plain)
			json.Unmarshal(bouncedRaw, &bounced)

			apps := bounced["apps"].(map[string]any)
			app, _ := json.Marshal(apps["crowdsec"])
			wantApp := `{"api_key":"{env.KEY}","api_url":"http://lapi:8080","appsec_fail_open":true,"enable_hard_fails":false,"enable_streaming":true}`
			if appSec != "" {
				wantApp = `{"api_key":"{env.KEY}","api_url":"http://lapi:8080","appsec_fail_open":true,"appsec_max_body_bytes":1048576,"appsec_url":"http://appsec:7422","enable_hard_fails":false,"enable_streaming":true}`
			}
			if string(app) != wantApp {
				t.Errorf("%s: crowdsec app = %s, want %s", name, app, wantApp)
			}
			delete(apps, "crowdsec")

			wantHandlers := []any{map[string]any{"handler": "crowdsec"}}
			if appSec != "" {
				wantHandlers = append(wantHandlers, map[string]any{"handler": "appsec"})
			}
			servers := apps["http"].(map[string]any)["servers"].(map[string]any)
			for serverName, rawServer := range servers {
				if !strings.HasPrefix(serverName, "internal:") {
					continue
				}
				srv := rawServer.(map[string]any)
				routes := srv["routes"].([]any)
				if first, _ := json.Marshal(routes[0]); !reflect.DeepEqual(routes[0], map[string]any{"handle": wantHandlers}) {
					t.Errorf("%s/%s: first route %s, want the bouncer", name, serverName, first)
				}
				srv["routes"] = routes[1:]
			}
			if !reflect.DeepEqual(plain, bounced) {
				t.Errorf("%s: the bouncer changed more than the protected servers' first route:\n%s\n%s", name, plainRaw, bouncedRaw)
			}

			for serverName, rawServer := range unprotectedServers(t, bouncedRaw) {
				if want := unprotectedServers(t, plainRaw)[serverName]; !bytes.Equal(rawServer, want) {
					t.Errorf("%s/%s: an unprotected server's bytes changed", name, serverName)
				}
			}
		}
	}
}

func unprotectedServers(t *testing.T, raw []byte) map[string]json.RawMessage {
	t.Helper()
	var cfg decoded
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	servers := map[string]json.RawMessage{}
	for name, server := range cfg.Apps.HTTP.Servers {
		if !strings.HasPrefix(name, "internal:") {
			servers[name] = server
		}
	}
	if len(servers) == 0 {
		t.Fatal("no unprotected servers to compare")
	}
	return servers
}

func TestUnservedProtectedGroups(t *testing.T) {
	m, ports := scenario(t, goldenScenarios(t)["groups-isolated"])
	delete(ports, "internal")
	cs := &CrowdSec{Groups: []string{"pubic", "default", "internal", "pubic"}}
	if got := UnservedProtectedGroups(m, ports, cs); !slices.Equal(got, []string{"internal", "pubic"}) {
		t.Errorf("unserved = %v, want internal (unpublished) and pubic (unknown)", got)
	}
	if got := UnservedProtectedGroups(m, ports, nil); got != nil {
		t.Errorf("unserved without CrowdSec = %v", got)
	}
}

// Invariant: every server writes its access log to stdout as JSON under a
// logger named after its group and port, apart from Caddy's own logs.
func TestRenderLogsEveryRequest(t *testing.T) {
	for name, snapshot := range goldenScenarios(t) {
		m, ports := scenario(t, snapshot)
		raw, err := Render(m, ports, Options{DataDir: "/data"})
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Logging struct {
				Logs map[string]json.RawMessage `json:"logs"`
			} `json:"logging"`
			Apps struct {
				HTTP struct {
					Servers map[string]struct {
						Logs struct {
							DefaultLoggerName string `json:"default_logger_name"`
						} `json:"logs"`
					} `json:"servers"`
				} `json:"http"`
			} `json:"apps"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		encoder, err := json.Marshal(logEncoder(proxy.DefaultAccessLog()))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := string(cfg.Logging.Logs["access"]), `{"writer":{"output":"stdout"},"encoder":`+string(encoder)+`,"include":["http.log.access"]}`; got != want {
			t.Errorf("%s: access log = %s, want %s", name, got, want)
		}
		if got, want := string(cfg.Logging.Logs["default"]), `{"encoder":`+string(encoder)+`,"exclude":["http.log.access"]}`; got != want {
			t.Errorf("%s: default log = %s, want %s", name, got, want)
		}
		if len(cfg.Apps.HTTP.Servers) == 0 {
			t.Fatalf("%s: no servers", name)
		}
		for serverName, srv := range cfg.Apps.HTTP.Servers {
			if srv.Logs.DefaultLoggerName != serverName {
				t.Errorf("%s/%s: access logger %q, want the server name", name, serverName, srv.Logs.DefaultLoggerName)
			}
		}
	}
}

type decoded struct {
	Admin struct {
		Disabled bool `json:"disabled"`
		Config   struct {
			Persist *bool `json:"persist"`
		} `json:"config"`
	} `json:"admin"`
	Apps struct {
		HTTP struct {
			Servers map[string]json.RawMessage `json:"servers"`
		} `json:"http"`
		TLS map[string]json.RawMessage `json:"tls"`
	} `json:"apps"`
}

type decodedServer struct {
	Listen         []string `json:"listen"`
	Protocols      []string `json:"protocols"`
	AutomaticHTTPS struct {
		Disable bool `json:"disable"`
	} `json:"automatic_https"`
	TLSConnectionPolicies []struct {
		CertificateSelection struct {
			AnyTag []string `json:"any_tag"`
		} `json:"certificate_selection"`
	} `json:"tls_connection_policies"`
}

// Invariant: Caddy never acts on its own: no admin listener, no persisted
// config, no automatic HTTPS, no HTTP/3, no storage maintenance.
func TestRenderKeepsCaddyPassive(t *testing.T) {
	for name, snapshot := range goldenScenarios(t) {
		m, ports := scenario(t, snapshot)
		raw, err := Render(m, ports, Options{DataDir: "/data"})
		if err != nil {
			t.Fatal(err)
		}
		var cfg decoded
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		if !cfg.Admin.Disabled || cfg.Admin.Config.Persist == nil || *cfg.Admin.Config.Persist {
			t.Errorf("%s: admin = %+v, want disabled and not persisted", name, cfg.Admin)
		}
		for _, field := range []string{"disable_ocsp_stapling", "disable_storage_check", "disable_storage_clean"} {
			if string(cfg.Apps.TLS[field]) != "true" {
				t.Errorf("%s: tls %s = %s, want true", name, field, cfg.Apps.TLS[field])
			}
		}
		if _, ok := cfg.Apps.TLS["automation"]; ok {
			t.Errorf("%s: tls automation present", name)
		}
		for serverName, rawServer := range cfg.Apps.HTTP.Servers {
			var srv decodedServer
			if err := json.Unmarshal(rawServer, &srv); err != nil {
				t.Fatal(err)
			}
			if !srv.AutomaticHTTPS.Disable || slices.Contains(srv.Protocols, "h3") || len(srv.Protocols) == 0 {
				t.Errorf("%s/%s: automatic_https %v protocols %v", name, serverName, srv.AutomaticHTTPS.Disable, srv.Protocols)
			}
		}
	}
}

// Invariant: a group's servers carry only routes attached to that group's
// Gateways and select only that group's certificates.
func TestRenderIsolatesGroups(t *testing.T) {
	m, ports := scenario(t, goldenScenarios(t)["groups-isolated"])
	raw, err := Render(m, ports, Options{DataDir: "/data"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg decoded
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Apps.HTTP.Servers) != 2 {
		t.Fatalf("servers = %v, want one per group", cfg.Apps.HTTP.Servers)
	}
	for name, wantTag, wantDial, forbiddenDial := "default:443", "apps/a/https", "10.0.0.1:8080", "10.0.1.1:8080"; ; name, wantTag, wantDial, forbiddenDial = "internal:443", "apps/b/https", "10.0.1.1:8080", "10.0.0.1:8080" {
		rawServer := string(cfg.Apps.HTTP.Servers[name])
		var srv decodedServer
		if err := json.Unmarshal([]byte(rawServer), &srv); err != nil {
			t.Fatal(err)
		}
		if tags := srv.TLSConnectionPolicies[0].CertificateSelection.AnyTag; !slices.Equal(tags, []string{wantTag}) {
			t.Errorf("%s selects certificates %v, want only %s", name, tags, wantTag)
		}
		if !strings.Contains(rawServer, wantDial) || strings.Contains(rawServer, forbiddenDial) {
			t.Errorf("%s routes cross groups: %s", name, rawServer)
		}
		if name == "internal:443" {
			break
		}
	}
	listens := map[string]bool{}
	for _, rawServer := range cfg.Apps.HTTP.Servers {
		var srv decodedServer
		json.Unmarshal(rawServer, &srv)
		if listens[srv.Listen[0]] {
			t.Errorf("two servers listen on %s", srv.Listen[0])
		}
		listens[srv.Listen[0]] = true
	}
}

func TestRenderRejectsADuplicateInternalPort(t *testing.T) {
	m, ports := scenario(t, goldenScenarios(t)["groups-isolated"])
	ports["internal"][443] = ports["default"][443]
	if _, err := Render(m, ports, Options{DataDir: "/data"}); err == nil {
		t.Fatal("two groups on one internal port rendered without error")
	}
}

func TestRenderServesOnlyPublishedPorts(t *testing.T) {
	m, ports := scenario(t, goldenScenarios(t)["groups-isolated"])
	delete(ports, "internal")
	raw, err := Render(m, ports, Options{DataDir: "/data"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg decoded
	json.Unmarshal(raw, &cfg)
	if _, ok := cfg.Apps.HTTP.Servers["internal:443"]; ok || len(cfg.Apps.HTTP.Servers) != 1 {
		t.Errorf("servers = %v, want only default:443", cfg.Apps.HTTP.Servers)
	}
	if strings.Contains(string(raw), "apps/b/https") {
		t.Error("an unpublished group's certificate was loaded")
	}
}

func TestRenderIsDeterministic(t *testing.T) {
	for name, snapshot := range goldenScenarios(t) {
		m, ports := scenario(t, snapshot)
		first, _ := Render(m, ports, Options{DataDir: "/data"})

		reversed := snapshot
		reversed.Gateways = slices.Clone(snapshot.Gateways)
		slices.Reverse(reversed.Gateways)
		reversed.HTTPRoutes = slices.Clone(snapshot.HTTPRoutes)
		slices.Reverse(reversed.HTTPRoutes)
		reversed.EndpointSlices = slices.Clone(snapshot.EndpointSlices)
		slices.Reverse(reversed.EndpointSlices)
		m2, ports2 := scenario(t, reversed)
		second, _ := Render(m2, ports2, Options{DataDir: "/data"})
		if !bytes.Equal(first, second) {
			t.Errorf("%s: output depends on input order", name)
		}
	}
}

func TestPathMatchers(t *testing.T) {
	tests := []struct {
		match proxy.PathMatch
		yes   []string
		no    []string
	}{
		{proxy.PathMatch{Type: proxy.PathExact, Value: "/foo"}, []string{"/foo"}, []string{"/foo/", "/foobar", "/Foo"}},
		{proxy.PathMatch{Type: proxy.PathExact, Value: "/a.b"}, []string{"/a.b"}, []string{"/axb"}},
		{proxy.PathMatch{Type: proxy.PathPrefix, Value: "/foo"}, []string{"/foo", "/foo/", "/foo/bar"}, []string{"/foobar", "/FOO"}},
		{proxy.PathMatch{Type: proxy.PathPrefix, Value: "/foo/"}, []string{"/foo", "/foo/bar"}, []string{"/foobar"}},
	}
	for _, test := range tests {
		m, ok := routeMatcher(proxy.Route{Match: proxy.Match{Path: test.match}})
		if !ok || m.PathRegexp == nil {
			t.Fatalf("%+v: no path matcher", test.match)
		}
		re := regexp.MustCompile(m.PathRegexp.Pattern)
		for _, p := range test.yes {
			if !re.MatchString(p) {
				t.Errorf("%+v should match %s", test.match, p)
			}
		}
		for _, p := range test.no {
			if re.MatchString(p) {
				t.Errorf("%+v should not match %s", test.match, p)
			}
		}
	}
	if _, ok := routeMatcher(proxy.Route{Match: proxy.Match{Path: proxy.PathMatch{Type: proxy.PathPrefix, Value: "/"}}}); ok {
		t.Error(`PathPrefix "/" with no hostname should match everything`)
	}
}

func TestWildcardHostMatcher(t *testing.T) {
	m := hostMatcher("*.example.com")
	re := regexp.MustCompile(m.HeaderRegexp["Host"].Pattern)
	for _, host := range []string{"a.example.com", "a.b.example.com", "A.Example.COM:8443"} {
		if !re.MatchString(host) {
			t.Errorf("wildcard should match %s", host)
		}
	}
	for _, host := range []string{"example.com", "aexample.com", "a.example.com.evil", "a.example.org"} {
		if re.MatchString(host) {
			t.Errorf("wildcard should not match %s", host)
		}
	}
	if exact := hostMatcher("a.example.com"); !slices.Equal(exact.Host, []string{"a.example.com"}) {
		t.Errorf("exact host matcher = %+v", exact)
	}
}

func TestRenderRefusesAServerItCannotServe(t *testing.T) {
	ports := proxy.PortMap{"default": {80: 10080}}
	for name, server := range map[string]proxy.Server{
		"unknown protocol":     {Port: 80, Protocol: "UDP", Hosts: []proxy.Host{{}}},
		"HTTPS without a cert": {Port: 80, Protocol: proxy.HTTPS, Hosts: []proxy.Host{{Hostname: "a.example"}}},
	} {
		plan := proxy.Plan{Groups: []proxy.Group{{Name: "default", Servers: []proxy.Server{server}}}}
		if _, err := Render(plan, ports, Options{DataDir: "/data"}); err == nil {
			t.Errorf("%s: rendered without error", name)
		}
	}
}

// Invariant: a setting gets one log, however many routes and servers use it.
func TestRenderSharesAccessLogs(t *testing.T) {
	verbose, same := &proxy.AccessLog{Query: true}, &proxy.AccessLog{Query: true}
	defaults := proxy.DefaultAccessLog()
	routes := func(log *proxy.AccessLog) []proxy.Route {
		return []proxy.Route{{Action: proxy.Action{Respond: 500}, AccessLog: log}, {Action: proxy.Action{Respond: 500}}}
	}
	plan := proxy.Plan{Groups: []proxy.Group{{Name: "a", Servers: []proxy.Server{
		{Port: 80, Protocol: proxy.HTTP, Hosts: []proxy.Host{{Hostname: "a.example", Routes: routes(verbose)}, {Hostname: "b.example", AccessLog: same, Routes: routes(&defaults)}}},
		{Port: 81, Protocol: proxy.HTTP, Hosts: []proxy.Host{{Routes: routes(same)}}},
	}}}}
	raw, err := Render(plan, proxy.PortMap{"a": {80: 1080, 81: 1081}}, Options{DataDir: "/data"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Logging struct {
			Logs map[string]struct{ Include, Exclude []string }
		}
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	custom := []string{"http.log.access.a:80.custom1", "http.log.access.a:81.custom1"}
	if logs := cfg.Logging.Logs; len(logs) != 3 || !slices.Equal(logs["access-custom1"].Include, custom) || !slices.Equal(logs["access"].Exclude, custom) {
		t.Errorf("logs = %+v, want one custom log for %v", logs, custom)
	}
}
