package gatewayapi

import (
	"net/http"
	"slices"

	"k8s.io/utils/ptr"

	"github.com/dvjn/node-lb/internal/proxy"
)

// Plan translates the model into what the proxy serves: the served listeners
// of each group's held ports, and the routes attached to them.
func (m Model) Plan() proxy.Plan {
	var plan proxy.Plan
	for _, group := range m.Groups {
		planned := proxy.Group{Name: group.Name}
		for _, gateway := range group.Gateways {
			if gateway.Served() {
				planned.Members = append(planned.Members, gateway.Key.String())
			}
		}
		slices.Sort(planned.Members)
		for _, port := range group.Ports {
			planned.Servers = append(planned.Servers, planServer(group, port))
		}
		plan.Groups = append(plan.Groups, planned)
	}
	return plan
}

func planServer(group *Group, port int32) proxy.Server {
	server := proxy.Server{Port: port}
	for _, gateway := range group.Gateways {
		for _, listener := range gateway.Listeners {
			if listener.Port != port || !listener.HoldsPort() {
				continue
			}
			server.Protocol = proxy.Protocol(listener.Protocol)
			if listener.Served() {
				server.Hosts = append(server.Hosts, planHost(gateway, listener))
			}
		}
	}
	slices.SortFunc(server.Hosts, func(a, b proxy.Host) int { return proxy.CompareHostnames(a.Hostname, b.Hostname) })
	return server
}

func planHost(gateway *Gateway, listener *Listener) proxy.Host {
	host := proxy.Host{Hostname: listener.Hostname, Certificate: listener.Certificate, AccessLog: gateway.AccessLog, ResponseHeaders: gateway.ResponseHeaders}
	for _, attachment := range listener.Routes {
		source := proxy.Source{
			Kind:      "HTTPRoute",
			Namespace: attachment.Route.Key.Namespace,
			Name:      attachment.Route.Key.Name,
			Created:   attachment.Route.Route.CreationTimestamp.Time,
		}
		accessLog, _ := overrideAccessLog(gateway.AccessLog, attachment.Route.Route.Annotations)
		for _, hostname := range attachment.Hostnames {
			for _, rule := range attachment.Route.Rules {
				action := planAction(rule)
				for i, match := range rule.Matches {
					host.Routes = append(host.Routes, proxy.Route{
						Hostname:  hostname,
						Match:     proxy.Match{Path: match},
						Action:    action,
						AccessLog: accessLog,
						Source:    source,
						Rule:      rule.Index,
						MatchIdx:  i,
					})
				}
			}
		}
	}
	slices.SortFunc(host.Routes, proxy.CompareRoutes)
	return host
}

// planAction applies HTTPRoute semantics: a redirect filter answers without
// a backend, and a rule without a ready backend answers 500.
func planAction(rule *Rule) proxy.Action {
	if filter := rule.Redirect; filter != nil {
		redirect := &proxy.Redirect{StatusCode: http.StatusFound, Scheme: filter.Scheme, Port: filter.Port}
		if filter.StatusCode != nil {
			redirect.StatusCode = *filter.StatusCode
		}
		if filter.Hostname != nil {
			redirect.Hostname = ptr.To(string(*filter.Hostname))
		}
		if filter.Path != nil {
			redirect.ReplaceFullPath = filter.Path.ReplaceFullPath
		}
		return proxy.Action{Redirect: redirect}
	}
	if len(rule.Upstreams) == 0 {
		return proxy.Action{Respond: http.StatusInternalServerError}
	}
	return proxy.Action{Proxy: &proxy.Upstreams{Endpoints: rule.Upstreams, Weighted: rule.Weighted}}
}
