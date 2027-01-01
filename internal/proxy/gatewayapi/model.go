package gatewayapi

import (
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/dvjn/node-lb/internal/proxy"
)

// Model is the single resolution that serving and status both read.
type Model struct {
	// Classes holds the GatewayClasses this controller manages, by name.
	Classes map[string]*Class
	// Gateways holds the Gateways of accepted classes, oldest first.
	Gateways []*Gateway
	// Groups holds the node-lb groups of accepted Gateways, ordered by their
	// oldest member.
	Groups []*Group
	// Routes holds every HTTPRoute, in namespace/name order.
	Routes []*Route
}

type Class struct {
	Class    *gatewayv1.GatewayClass
	Accepted bool
	Reason   string
	Message  string
	// AccessLog is nil for the built-in default.
	AccessLog       *proxy.AccessLog
	ResponseHeaders map[string]string
}

type Gateway struct {
	Key      types.NamespacedName
	Gateway  *gatewayv1.Gateway
	Group    string
	Accepted bool
	Reason   string
	Message  string
	// AccessLog and ResponseHeaders are the class's with the Gateway's own
	// changes.
	AccessLog       *proxy.AccessLog
	ResponseHeaders map[string]string

	Listeners []*Listener
}

// Served reports whether the Gateway is accepted and serves at least one
// listener.
func (g *Gateway) Served() bool {
	if !g.Accepted {
		return false
	}
	for _, listener := range g.Listeners {
		if listener.Served() {
			return true
		}
	}
	return false
}

type Listener struct {
	Name     gatewayv1.SectionName
	Hostname string
	Port     int32
	Protocol gatewayv1.ProtocolType

	// Supported is false for protocols and TLS modes this gateway refuses.
	Supported bool
	// UnsupportedReason and UnsupportedBy explain an unsupported listener.
	UnsupportedReason string
	UnsupportedBy     string
	// Conflict is the ListenerConditionReason that makes the listener lose
	// its port, or empty.
	Conflict        string
	ConflictMessage string
	// CertReason is the ListenerConditionReason for an unusable certificate,
	// or empty.
	CertReason  string
	CertMessage string
	Certificate *proxy.Certificate
	// HTTPRouteAllowed is false when allowedRoutes.kinds excludes HTTPRoute.
	HTTPRouteAllowed bool
	InvalidKinds     bool

	allowed *gatewayv1.AllowedRoutes

	// Routes holds the routes accepted on this listener.
	Routes []*Attachment
}

// HoldsPort reports whether the listener claims its port in its group.
func (l *Listener) HoldsPort() bool { return l.Supported && l.Conflict == "" }

// Served reports whether the listener is rendered into Caddy.
func (l *Listener) Served() bool {
	return l.HoldsPort() && l.CertReason == "" && l.HTTPRouteAllowed
}

// Group is the set of accepted Gateways that share one node-lb group, and so
// one Service and one Caddy server per port.
type Group struct {
	Name     string
	Gateways []*Gateway
	// Ports holds the distinct ports of listeners that hold a port, sorted.
	Ports []int32
}

// Attachment is a route accepted on one listener.
type Attachment struct {
	Route     *Route
	Hostnames []string
}

type Route struct {
	Key   types.NamespacedName
	Route *gatewayv1.HTTPRoute

	// Unsupported names the first field this gateway refuses, or is empty.
	Unsupported string
	// RefsReason is the RouteConditionReason of the first unresolved
	// backendRef, or empty.
	RefsReason  string
	RefsMessage string

	// Ignored explains annotations with a value that cannot be used.
	Ignored string

	Parents []*Parent
	Rules   []*Rule
}

// Parent is the result for one parentRef that names a Gateway of ours.
type Parent struct {
	Ref      gatewayv1.ParentReference
	Gateway  types.NamespacedName
	Accepted bool
	Reason   string
	Message  string
}

type Rule struct {
	Index    int
	Matches  []proxy.PathMatch
	Redirect *gatewayv1.HTTPRequestRedirectFilter
	// Upstreams is empty when no backendRef has a ready endpoint; the rule
	// then answers 500.
	Upstreams []proxy.Upstream
	Weighted  bool
}
