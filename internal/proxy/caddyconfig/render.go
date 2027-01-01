package caddyconfig

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dvjn/node-lb/internal/proxy"
)

// GracePeriod is how long Caddy lets requests finish when it stops or
// reloads.
const GracePeriod = 10 * time.Second

// AccessLogger names the loggers of the access logs; each server logs as
// AccessLogger.<group>:<port>.
const AccessLogger = "http.log.access"

type Options struct {
	// DataDir is Caddy's storage.
	DataDir string
	// CrowdSec, when set, bounces requests to some groups.
	CrowdSec *CrowdSec
	// TrustedProxies are the address ranges whose X-Forwarded-* headers are
	// believed. Everyone else's are replaced.
	TrustedProxies []string
	// StreamCloseDelay is how long connections such as WebSockets stay open
	// after a reload replaced the config they started under, and with them
	// that config. At zero every change to any route or backend cuts them.
	StreamCloseDelay time.Duration
}

// CrowdSec runs a CrowdSec bouncer in front of every route of Groups. It
// fails open: while the LAPI or the AppSec component is unreachable,
// requests are served.
type CrowdSec struct {
	APIURL string
	// APIKey is the bouncer key, or a Caddy placeholder such as {env.NAME}
	// that Caddy replaces when it loads the config.
	APIKey string
	// AppSecURL, when set, also sends every request to the AppSec component,
	// with at most AppSecMaxBodyBytes of its body.
	AppSecURL string
	Groups    []string
	// PullInterval is how often the bouncer pulls new decisions; zero keeps
	// the bouncer's default of 60s.
	PullInterval time.Duration
}

// AppSecMaxBodyBytes caps the request body the bouncer buffers for AppSec;
// the rest of the body streams to the backend unchecked.
const AppSecMaxBodyBytes = 1 << 20

// Render builds the Caddy config for the served servers of every group.
// Each (group, listener port) pair becomes one Caddy server on its internal
// port, so routes and certificates never cross groups.
func Render(plan proxy.Plan, ports proxy.PortMap, opts Options) ([]byte, error) {
	cfg := config{
		Admin:   admin{Disabled: true, Config: adminConfig{Persist: false}},
		Storage: storage{Module: "file_system", Root: opts.DataDir},
		Apps: apps{
			HTTP: httpApp{GracePeriod: GracePeriod.String(), Servers: map[string]*server{}},
			TLS:  tlsApp{DisableOCSPStapling: true, DisableStorageCheck: true, DisableStorageClean: true},
		},
	}
	if cs := opts.CrowdSec; cs != nil {
		app := &crowdSecApp{
			APIURL:          cs.APIURL,
			APIKey:          cs.APIKey,
			AppSecURL:       cs.AppSecURL,
			EnableStreaming: true,
			EnableHardFails: false,
			AppSecFailOpen:  true,
		}
		if cs.PullInterval > 0 {
			app.TickerInterval = cs.PullInterval.String()
		}
		if cs.AppSecURL != "" {
			app.AppSecMaxBody = AppSecMaxBodyBytes
		}
		cfg.Apps.CrowdSec = app
	}

	logs := newAccessLogs()
	var pems []pemCertificate
	listening := map[int32]string{}
	for _, group := range plan.Groups {
		for _, planned := range group.Servers {
			internal, served := servedPort(group, planned, ports)
			if !served {
				continue
			}
			name := fmt.Sprintf("%s:%d", group.Name, planned.Port)
			if other, taken := listening[internal]; taken {
				return nil, fmt.Errorf("internal port %d is assigned to both %s and %s", internal, other, name)
			}
			listening[internal] = name
			srv, err := renderServer(name, planned, internal, opts.StreamCloseDelay, logs)
			if err != nil {
				return nil, fmt.Errorf("server %s: %w", name, err)
			}
			srv.Logs = serverLogs{DefaultLoggerName: name}
			srv.Routes = append([]route{dropForgedHeaders(opts.TrustedProxies)}, srv.Routes...)
			if cs := opts.CrowdSec; cs != nil && slices.Contains(cs.Groups, group.Name) {
				srv.Routes = append([]route{bouncer(cs)}, srv.Routes...)
			}
			if len(opts.TrustedProxies) > 0 {
				srv.TrustedProxies = &ipRanges{Source: "static", Ranges: opts.TrustedProxies}
				srv.TrustedProxiesStrict = 1
			}
			cfg.Apps.HTTP.Servers[name] = srv
			for _, host := range planned.Hosts {
				if host.Certificate != nil {
					pems = append(pems, pemCertificate{
						Certificate: string(host.Certificate.Cert),
						Key:         string(host.Certificate.Key),
						Tags:        []string{host.Certificate.Tag},
					})
				}
			}
		}
	}
	cfg.Logging.Logs = logs.logs
	cfg.Logging.Logs["default"] = logConfig{Encoder: logEncoder(proxy.DefaultAccessLog()), Exclude: []string{AccessLogger}}
	if len(pems) > 0 {
		slices.SortFunc(pems, func(a, b pemCertificate) int { return cmp.Compare(a.Tags[0], b.Tags[0]) })
		cfg.Apps.TLS.Certificates = &certificates{LoadPEM: pems}
	}
	return json.Marshal(cfg)
}

// servedPort returns the internal port of a server Render serves.
func servedPort(group proxy.Group, planned proxy.Server, ports proxy.PortMap) (int32, bool) {
	internal, published := ports[group.Name][planned.Port]
	return internal, published && len(planned.Hosts) > 0
}

// UnservedProtectedGroups lists, sorted, the groups of cs with no server that
// Render serves; their requests reach no bouncer because none are served.
func UnservedProtectedGroups(plan proxy.Plan, ports proxy.PortMap, cs *CrowdSec) []string {
	if cs == nil {
		return nil
	}
	served := map[string]bool{}
	for _, group := range plan.Groups {
		for _, planned := range group.Servers {
			if _, ok := servedPort(group, planned, ports); ok {
				served[group.Name] = true
			}
		}
	}
	var unserved []string
	for _, name := range cs.Groups {
		if !served[name] && !slices.Contains(unserved, name) {
			unserved = append(unserved, name)
		}
	}
	slices.Sort(unserved)
	return unserved
}

func renderServer(name string, planned proxy.Server, internal int32, streamCloseDelay time.Duration, logs *accessLogs) (*server, error) {
	srv := &server{
		Listen:         []string{fmt.Sprintf(":%d", internal)},
		Protocols:      []string{"h1"},
		AutomaticHTTPS: autoHTTPS{Disable: true},
	}
	switch planned.Protocol {
	case proxy.HTTP:
	case proxy.HTTPS:
		srv.Protocols = []string{"h1", "h2"}
		srv.StrictSNIHost = true
		var tags []string
		for _, host := range planned.Hosts {
			if host.Certificate == nil {
				return nil, fmt.Errorf("HTTPS host %q has no certificate", host.Hostname)
			}
			tags = append(tags, host.Certificate.Tag)
		}
		srv.TLSConnectionPolicies = []tlsPolicy{{CertificateSelection: certificateSelection{AnyTag: tags}}}
	default:
		return nil, fmt.Errorf("protocol %q is not supported", planned.Protocol)
	}
	for _, host := range planned.Hosts {
		logger := logs.logger(name, host.AccessLog)
		group := route{Terminal: true}
		if logger != name {
			group.Handle = append(group.Handle, logAs(logger))
		}
		if planned.Protocol == proxy.HTTPS {
			group.Handle = append(group.Handle, defaultHeaders(host.ResponseHeaders)...)
		}
		routes := hostRoutes(host, planned, streamCloseDelay)
		for i, r := range host.Routes {
			if own := logs.logger(name, r.AccessLog); own != logger {
				routes[i].Handle = append([]handler{logAs(own)}, routes[i].Handle...)
			}
		}
		group.Handle = append(group.Handle, handler{Handler: "subroute", Routes: append(routes, notFound())})
		if host.Hostname != "" {
			group.Match = []matcher{hostMatcher(host.Hostname)}
		}
		srv.Routes = append(srv.Routes, group)
	}
	srv.Routes = append(srv.Routes, notFound())
	return srv, nil
}

func hostRoutes(host proxy.Host, planned proxy.Server, streamCloseDelay time.Duration) []route {
	var routes []route
	for _, r := range host.Routes {
		rendered := route{Handle: []handler{actionHandler(r.Action, planned, streamCloseDelay)}, Terminal: true}
		if m, ok := routeMatcher(r); ok {
			rendered.Match = []matcher{m}
		}
		routes = append(routes, rendered)
	}
	return routes
}

func hostMatcher(host string) matcher {
	if suffix, wildcard := strings.CutPrefix(host, "*"); wildcard {
		pattern := `(?i)^[^.:]+(\.[^.:]+)*` + regexp.QuoteMeta(suffix) + `(:\d+)?$`
		return matcher{HeaderRegexp: map[string]regexpMatcher{"Host": {Pattern: pattern}}}
	}
	return matcher{Host: []string{host}}
}

func routeMatcher(r proxy.Route) (matcher, bool) {
	var m matcher
	if r.Hostname != "" {
		m = hostMatcher(r.Hostname)
	}
	path := r.Match.Path
	switch path.Type {
	case proxy.PathExact:
		m.PathRegexp = &regexpMatcher{Pattern: "^" + regexp.QuoteMeta(path.Value) + "$"}
	case proxy.PathPrefix:
		if prefix := strings.TrimSuffix(path.Value, "/"); prefix != "" {
			m.PathRegexp = &regexpMatcher{Pattern: "^" + regexp.QuoteMeta(prefix) + "(/.*)?$"}
		}
	}
	return m, m.Host != nil || m.HeaderRegexp != nil || m.PathRegexp != nil
}

func actionHandler(action proxy.Action, planned proxy.Server, streamCloseDelay time.Duration) handler {
	switch {
	case action.Redirect != nil:
		return handler{Handler: "static_response", StatusCode: action.Redirect.StatusCode,
			Headers: map[string][]string{"Location": {redirectLocation(*action.Redirect, planned.Protocol, planned.Port)}}}
	case action.Proxy == nil:
		return handler{Handler: "static_response", StatusCode: action.Respond}
	}
	h := handler{
		Handler:       "reverse_proxy",
		LoadBalancing: &loadBalancing{SelectionPolicy: selectionPolicy{Policy: "round_robin"}, Retries: 2},
		Transport:     &transport{Protocol: "http", KeepAlive: keepAlive{IdleTimeout: "5s"}},

		Headers: &proxyHeaders{Request: headerOps{Set: map[string][]string{"X-Real-Ip": {"{http.vars.client_ip}"}}}},
	}
	if streamCloseDelay > 0 {
		h.StreamCloseDelay = streamCloseDelay.String()
	}
	for _, u := range action.Proxy.Endpoints {
		h.Upstreams = append(h.Upstreams, upstream{Dial: u.Addr.String()})
		if action.Proxy.Weighted {
			h.LoadBalancing.SelectionPolicy.Weights = append(h.LoadBalancing.SelectionPolicy.Weights, u.Weight)
		}
	}
	if action.Proxy.Weighted {
		h.LoadBalancing.SelectionPolicy.Policy = "weighted_round_robin"
	}
	if hasAlternative(action.Proxy.Endpoints) {
		h.HealthChecks = &healthChecks{Passive: passiveHealthChecks{FailDuration: "10s", MaxFails: 1}}
	}
	return h
}

// hasAlternative reports whether requests can go to another endpoint while
// one is left out.
func hasAlternative(endpoints []proxy.Upstream) bool {
	return slices.ContainsFunc(endpoints, func(u proxy.Upstream) bool { return u.Addr != endpoints[0].Addr })
}

// bouncer matches every request and passes on the ones CrowdSec allows.
func bouncer(cs *CrowdSec) route {
	r := route{Handle: []handler{{Handler: "crowdsec"}}}
	if cs.AppSecURL != "" {
		r.Handle = append(r.Handle, handler{Handler: "appsec"})
	}
	return r
}

// withContent lists every status but 1xx and 304 Not Modified, whose headers
// would replace those of the response the client has stored.
var withContent = []int{2, 300, 301, 302, 303, 305, 307, 308, 4, 5}

// clientAddressHeaders can name the client's address or port to a backend,
// next to the X-Forwarded-For, -Proto and -Host that Caddy itself replaces.
var clientAddressHeaders = []string{"Forwarded", "X-Forwarded-Port", "True-Client-IP", "CF-Connecting-IP"}

// dropForgedHeaders removes clientAddressHeaders from requests that do not
// come from a trusted proxy.
func dropForgedHeaders(trusted []string) route {
	r := route{Handle: []handler{{Handler: "headers", Request: &headerOps{Delete: clientAddressHeaders}}}}
	if len(trusted) > 0 {
		r.Match = []matcher{{Not: []matcher{{RemoteIP: &remoteIP{Ranges: trusted}}}}}
	}
	return r
}

// defaultHeaders sets each header on responses that lack it.
func defaultHeaders(headers map[string]string) []handler {
	var handlers []handler
	for _, name := range slices.Sorted(maps.Keys(headers)) {
		handlers = append(handlers, handler{Handler: "headers", Response: &responseHeaders{
			Set:      map[string][]string{name: {headers[name]}},
			Deferred: true,
			Require:  responseMatcher{StatusCode: withContent, Headers: map[string][]string{name: nil}},
		}})
	}
	return handlers
}

func notFound() route {
	return route{Handle: []handler{{Handler: "static_response", StatusCode: http.StatusNotFound}}}
}
