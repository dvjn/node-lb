package gatewayapi

import (
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/dvjn/node-lb/internal/endpoints"
	"github.com/dvjn/node-lb/internal/proxy"
)

func resolveRoute(route *gatewayv1.HTTPRoute, gateways map[types.NamespacedName]*Gateway, namespaceLabels map[string]map[string]string, services map[types.NamespacedName]*corev1.Service, lookup *endpoints.Lookup) *Route {
	resolved := &Route{
		Key:         types.NamespacedName{Namespace: route.Namespace, Name: route.Name},
		Route:       route,
		Unsupported: unsupportedField(route),
	}
	_, resolved.Ignored = overrideAccessLog(nil, route.Annotations)
	if _, set := route.Annotations[ResponseHeadersAnnotation]; set {
		resolved.Ignored = joinMessages(resolved.Ignored, ResponseHeadersAnnotation+" is ignored: only a GatewayClass or Gateway can set it")
	}

	for _, ref := range route.Spec.ParentRefs {
		if (ref.Group != nil && *ref.Group != gatewayv1.GroupName) || (ref.Kind != nil && *ref.Kind != "Gateway") {
			continue
		}
		key := types.NamespacedName{Namespace: route.Namespace, Name: string(ref.Name)}
		if ref.Namespace != nil {
			key.Namespace = string(*ref.Namespace)
		}
		gateway := gateways[key]
		if gateway == nil {
			continue
		}
		resolved.Parents = append(resolved.Parents, &Parent{Ref: ref, Gateway: key})
	}
	if len(resolved.Parents) == 0 {
		return resolved
	}
	if resolved.Unsupported == "" {
		resolved.Rules = resolveRules(route, services, lookup, resolved)
	}

	for _, parent := range resolved.Parents {
		attach(resolved, parent, gateways[parent.Gateway], namespaceLabels)
	}
	return resolved
}

func attach(route *Route, parent *Parent, gateway *Gateway, namespaceLabels map[string]map[string]string) {
	refuse := func(reason gatewayv1.RouteConditionReason, message string) {
		parent.Reason, parent.Message = string(reason), message
	}
	if !gateway.Accepted {
		refuse(gatewayv1.RouteReasonNoMatchingParent, fmt.Sprintf("Gateway %s is not accepted", gateway.Key))
		return
	}
	if route.Unsupported != "" {
		refuse(gatewayv1.RouteReasonUnsupportedValue, route.Unsupported+" is not supported")
		return
	}

	var matched, allowed []*Listener
	for _, listener := range gateway.Listeners {
		if parent.Ref.SectionName != nil && *parent.Ref.SectionName != listener.Name {
			continue
		}
		if parent.Ref.Port != nil && *parent.Ref.Port != listener.Port {
			continue
		}
		matched = append(matched, listener)
		if listener.Served() && namespaceAllowed(listener.allowed, route.Key.Namespace, gateway.Key.Namespace, namespaceLabels) {
			allowed = append(allowed, listener)
		}
	}
	if len(allowed) == 0 {
		refuse(attachRefusal(matched))
		return
	}

	var routeHostnames []string
	for _, hostname := range route.Route.Spec.Hostnames {
		routeHostnames = append(routeHostnames, string(hostname))
	}
	attached := false
	for _, listener := range allowed {
		hostnames := proxy.IntersectHostnames(listener.Hostname, routeHostnames)
		if len(hostnames) == 0 {
			continue
		}
		attached = true
		if !slices.ContainsFunc(listener.Routes, func(a *Attachment) bool { return a.Route == route }) {
			listener.Routes = append(listener.Routes, &Attachment{Route: route, Hostnames: hostnames})
		}
	}
	if !attached {
		refuse(gatewayv1.RouteReasonNoMatchingListenerHostname, "no matching listener's hostname intersects the route's hostnames")
		return
	}
	parent.Accepted = true
	parent.Reason, parent.Message = string(gatewayv1.RouteReasonAccepted), route.Ignored
}

// attachRefusal picks the reason when no matched listener serves the route.
// Listeners that are programmed but refuse it by kind or namespace make it
// NotAllowedByListeners; otherwise no listener could take it at all.
func attachRefusal(matched []*Listener) (gatewayv1.RouteConditionReason, string) {
	if len(matched) == 0 {
		return gatewayv1.RouteReasonNoMatchingParent, "no listener matches the parentRef's sectionName and port"
	}
	for _, listener := range matched {
		if listener.HoldsPort() && listener.CertReason == "" {
			return gatewayv1.RouteReasonNotAllowedByListeners, "no matching listener allows this route"
		}
	}
	return gatewayv1.RouteReasonNoMatchingParent, "no matching listener is programmed"
}

func namespaceAllowed(allowed *gatewayv1.AllowedRoutes, routeNamespace, gatewayNamespace string, namespaceLabels map[string]map[string]string) bool {
	from := gatewayv1.NamespacesFromSame
	var selector *metav1.LabelSelector
	if allowed != nil && allowed.Namespaces != nil {
		if allowed.Namespaces.From != nil {
			from = *allowed.Namespaces.From
		}
		selector = allowed.Namespaces.Selector
	}
	switch from {
	case gatewayv1.NamespacesFromAll:
		return true
	case gatewayv1.NamespacesFromSame:
		return routeNamespace == gatewayNamespace
	case gatewayv1.NamespacesFromSelector:
		if selector == nil {
			return false
		}
		parsed, err := metav1.LabelSelectorAsSelector(selector)
		if err != nil {
			return false
		}
		labelSet, known := namespaceLabels[routeNamespace]
		return known && parsed.Matches(labels.Set(labelSet))
	}
	return false
}

// unsupportedField names the first route field this gateway would otherwise
// serve more broadly than written.
func unsupportedField(route *gatewayv1.HTTPRoute) string {
	for i, rule := range route.Spec.Rules {
		at := fmt.Sprintf("spec.rules[%d]", i)
		for j, match := range rule.Matches {
			at := fmt.Sprintf("%s.matches[%d]", at, j)
			switch {
			case len(match.Headers) > 0:
				return at + ".headers"
			case len(match.QueryParams) > 0:
				return at + ".queryParams"
			case match.Method != nil:
				return at + ".method"
			case match.Path != nil && match.Path.Type != nil &&
				*match.Path.Type != gatewayv1.PathMatchExact && *match.Path.Type != gatewayv1.PathMatchPathPrefix:
				return fmt.Sprintf("%s.path.type %s", at, *match.Path.Type)
			}
		}
		for k, filter := range rule.Filters {
			if filter.Type != gatewayv1.HTTPRouteFilterRequestRedirect {
				return fmt.Sprintf("%s.filters[%d].type %s", at, k, filter.Type)
			}
			if field := unsupportedRedirect(filter.RequestRedirect); field != "" {
				return fmt.Sprintf("%s.filters[%d].requestRedirect.%s", at, k, field)
			}
		}
		for k, backend := range rule.BackendRefs {
			if len(backend.Filters) > 0 {
				return fmt.Sprintf("%s.backendRefs[%d].filters", at, k)
			}
		}
		switch {
		case rule.Timeouts != nil:
			return at + ".timeouts"
		case rule.Retry != nil:
			return at + ".retry"
		case rule.SessionPersistence != nil:
			return at + ".sessionPersistence"
		}
	}
	return ""
}

func unsupportedRedirect(redirect *gatewayv1.HTTPRequestRedirectFilter) string {
	switch {
	case redirect == nil:
		return ""
	case redirect.Scheme != nil && *redirect.Scheme != "http" && *redirect.Scheme != "https":
		return "scheme " + *redirect.Scheme
	case redirect.StatusCode != nil && !slices.Contains([]int{301, 302, 303, 307, 308}, *redirect.StatusCode):
		return fmt.Sprintf("statusCode %d", *redirect.StatusCode)
	case redirect.Path != nil && redirect.Path.Type != gatewayv1.FullPathHTTPPathModifier:
		return fmt.Sprintf("path.type %s", redirect.Path.Type)
	}
	return ""
}
