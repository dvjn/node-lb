package proxy

import (
	"cmp"
	"strings"
	"time"
)

// Plan is what the proxy serves. Every input API translates into it; it is
// the only input to rendering, port allocation and the group Service.
type Plan struct {
	// Groups are in precedence order: an earlier group keeps a contested
	// internal port.
	Groups []Group
}

// Group is one node-lb group: one Service, one Caddy server per port.
type Group struct {
	Name string
	// Members names the objects served on the group, sorted; the group
	// Service lists them.
	Members []string
	// Servers holds one server per held listener port, by port.
	Servers []Server
}

// Ports returns the group Service's ports.
func (g Group) Ports() []int32 {
	ports := make([]int32, 0, len(g.Servers))
	for _, server := range g.Servers {
		ports = append(ports, server.Port)
	}
	return ports
}

type Protocol string

const (
	HTTP  Protocol = "HTTP"
	HTTPS Protocol = "HTTPS"
)

// Server is one listener port of a group. Its internal port comes from the
// PortMap.
type Server struct {
	Port     int32
	Protocol Protocol
	// Hosts are most specific first. A server without hosts keeps its port
	// but is not served.
	Hosts []Host
}

type Host struct {
	// Hostname is empty, exact or "*.suffix".
	Hostname string
	// Certificate is set on every host of an HTTPS server.
	Certificate *Certificate
	// ResponseHeaders are added to HTTPS responses that lack them.
	ResponseHeaders map[string]string
	// AccessLog is for requests no route matches; nil is the default.
	AccessLog *AccessLog
	// Routes are in precedence order; a request no route matches gets 404.
	Routes []Route
}

type Certificate struct {
	// Tag is unique across the plan.
	Tag       string
	Cert, Key []byte
}

type Route struct {
	// Hostname is the request hostname the route matches; empty matches any.
	Hostname string
	Match    Match
	Action   Action
	// AccessLog is nil for the default.
	AccessLog *AccessLog
	Source    Source
	Rule      int
	MatchIdx  int
}

type Match struct {
	Path PathMatch
}

type PathType string

const (
	PathExact  PathType = "Exact"
	PathPrefix PathType = "PathPrefix"
)

type PathMatch struct {
	Type  PathType
	Value string
}

// Source names the object a route came from.
type Source struct {
	Kind, Namespace, Name string
	Created               time.Time
}

// Action is what a route does; exactly one field is set.
type Action struct {
	Proxy    *Upstreams
	Redirect *Redirect
	// Respond is a fixed status code.
	Respond int
}

type Upstreams struct {
	Endpoints []Upstream
	Weighted  bool
}

type Redirect struct {
	StatusCode      int
	Scheme          *string
	Hostname        *string
	ReplaceFullPath *string
	Port            *int32
}

// CompareHostnames puts exact hostnames first, then wildcards, longer
// first, then the empty hostname that matches everything.
func CompareHostnames(a, b string) int {
	rank := func(host string) int {
		switch {
		case host == "":
			return 2
		case strings.HasPrefix(host, "*."):
			return 1
		}
		return 0
	}
	return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(len(b), len(a)), cmp.Compare(a, b))
}

// CompareRoutes orders routes by precedence: the most specific hostname,
// then Exact before PathPrefix and longer prefixes first, then the oldest
// source, then namespace/name, then rule and match order.
func CompareRoutes(a, b Route) int {
	if c := CompareHostnames(a.Hostname, b.Hostname); c != 0 {
		return c
	}
	if a.Match.Path.Type != b.Match.Path.Type {
		if a.Match.Path.Type == PathExact {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(len(b.Match.Path.Value), len(a.Match.Path.Value)); c != 0 {
		return c
	}
	if c := a.Source.Created.Compare(b.Source.Created); c != 0 {
		return c
	}
	return cmp.Or(
		cmp.Compare(a.Source.Namespace, b.Source.Namespace),
		cmp.Compare(a.Source.Name, b.Source.Name),
		cmp.Compare(a.Rule, b.Rule),
		cmp.Compare(a.MatchIdx, b.MatchIdx),
		cmp.Compare(a.Match.Path.Value, b.Match.Path.Value),
	)
}
