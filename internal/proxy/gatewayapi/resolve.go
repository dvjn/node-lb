package gatewayapi

import (
	"cmp"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/dvjn/node-lb/internal/domain"
	"github.com/dvjn/node-lb/internal/endpoints"
)

// Resolve computes classes, Gateways, listeners, route attachment and
// backends from one snapshot.
func Resolve(s Snapshot, o Options) Model {
	m := Model{Classes: map[string]*Class{}}
	for i := range s.GatewayClasses {
		class := &s.GatewayClasses[i]
		if class.Spec.ControllerName != o.ControllerName {
			continue
		}
		resolved := &Class{Class: class, Accepted: true, Reason: string(gatewayv1.GatewayClassReasonAccepted)}
		if class.Spec.ParametersRef != nil {
			resolved.Accepted = false
			resolved.Reason = string(gatewayv1.GatewayClassReasonInvalidParameters)
			resolved.Message = "parametersRef is not supported"
		} else {
			var ignoredLog, ignoredHeaders string
			resolved.AccessLog, ignoredLog = overrideAccessLog(nil, class.Annotations)
			resolved.ResponseHeaders, ignoredHeaders = overrideResponseHeaders(nil, class.Annotations)
			resolved.Message = joinMessages(ignoredLog, ignoredHeaders)
		}
		m.Classes[class.Name] = resolved
	}

	secrets := map[types.NamespacedName]*corev1.Secret{}
	for i := range s.Secrets {
		secrets[types.NamespacedName{Namespace: s.Secrets[i].Namespace, Name: s.Secrets[i].Name}] = &s.Secrets[i]
	}

	byKey := map[types.NamespacedName]*Gateway{}
	for i := range s.Gateways {
		gateway := &s.Gateways[i]
		class := m.Classes[string(gateway.Spec.GatewayClassName)]
		if class == nil || !class.Accepted {
			continue
		}
		resolved := resolveGateway(gateway, class, secrets)
		m.Gateways = append(m.Gateways, resolved)
		byKey[resolved.Key] = resolved
	}
	slices.SortFunc(m.Gateways, func(a, b *Gateway) int { return compareAge(a.Gateway, b.Gateway) })

	m.Groups = groupGateways(m.Gateways)

	namespaceLabels := map[string]map[string]string{}
	for _, namespace := range s.Namespaces {
		namespaceLabels[namespace.Name] = namespace.Labels
	}
	services := map[types.NamespacedName]*corev1.Service{}
	var servicePointers []*corev1.Service
	for i := range s.Services {
		service := &s.Services[i]
		services[types.NamespacedName{Namespace: service.Namespace, Name: service.Name}] = service
		servicePointers = append(servicePointers, service)
	}
	lookup := endpoints.NewLookup(servicePointers, s.EndpointSlices)

	for i := range s.HTTPRoutes {
		route := resolveRoute(&s.HTTPRoutes[i], byKey, namespaceLabels, services, lookup)
		m.Routes = append(m.Routes, route)
	}
	slices.SortFunc(m.Routes, func(a, b *Route) int { return compareKeys(a.Key, b.Key) })
	return m
}

func resolveGateway(gateway *gatewayv1.Gateway, class *Class, secrets map[types.NamespacedName]*corev1.Secret) *Gateway {
	resolved := &Gateway{
		Key:      types.NamespacedName{Namespace: gateway.Namespace, Name: gateway.Name},
		Gateway:  gateway,
		Group:    gatewayGroup(gateway),
		Accepted: true,
		Reason:   string(gatewayv1.GatewayReasonAccepted),
	}
	switch {
	case len(gateway.Spec.Addresses) > 0:
		resolved.Accepted = false
		resolved.Reason = string(gatewayv1.GatewayReasonUnsupportedAddress)
		resolved.Message = "spec.addresses is not supported; choose a node-lb group with spec.infrastructure.labels"
	case gateway.Spec.Infrastructure != nil && gateway.Spec.Infrastructure.ParametersRef != nil:
		resolved.Accepted = false
		resolved.Reason = string(gatewayv1.GatewayReasonInvalidParameters)
		resolved.Message = "spec.infrastructure.parametersRef is not supported"
	case gateway.Spec.TLS != nil:
		resolved.Accepted = false
		resolved.Reason = string(gatewayv1.GatewayReasonListenersNotValid)
		resolved.Message = "spec.tls is not supported"
	default:
		var ignoredLog, ignoredHeaders string
		resolved.AccessLog, ignoredLog = overrideAccessLog(class.AccessLog, gateway.Annotations)
		resolved.ResponseHeaders, ignoredHeaders = overrideResponseHeaders(class.ResponseHeaders, gateway.Annotations)
		resolved.Message = joinMessages(ignoredLog, ignoredHeaders)
	}
	resolved.Listeners = resolveListeners(gateway, secrets)
	return resolved
}

func gatewayGroup(gateway *gatewayv1.Gateway) string {
	if gateway.Spec.Infrastructure != nil {
		if group := gateway.Spec.Infrastructure.Labels[gatewayv1.LabelKey(domain.GroupLabel)]; group != "" {
			return string(group)
		}
	}
	return domain.DefaultGroup
}

// groupGateways assigns listener conflicts across each group and collects
// the ports the group's Service exposes.
func groupGateways(gateways []*Gateway) []*Group {
	var groups []*Group
	byName := map[string]*Group{}
	for _, gateway := range gateways {
		if !gateway.Accepted {
			continue
		}
		group := byName[gateway.Group]
		if group == nil {
			group = &Group{Name: gateway.Group}
			byName[gateway.Group] = group
			groups = append(groups, group)
		}
		group.Gateways = append(group.Gateways, gateway)
	}
	for _, group := range groups {
		assignConflicts(group.Gateways, group.Name)
		for _, gateway := range group.Gateways {
			for _, listener := range gateway.Listeners {
				if listener.HoldsPort() && !slices.Contains(group.Ports, listener.Port) {
					group.Ports = append(group.Ports, listener.Port)
				}
			}
		}
		slices.Sort(group.Ports)
	}
	return groups
}

// compareAge orders objects by creation time, then namespace and name, which
// is the precedence for contested listeners and ports.
func compareAge(a, b *gatewayv1.Gateway) int {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		if a.CreationTimestamp.Before(&b.CreationTimestamp) {
			return -1
		}
		return 1
	}
	return compareKeys(types.NamespacedName{Namespace: a.Namespace, Name: a.Name},
		types.NamespacedName{Namespace: b.Namespace, Name: b.Name})
}

func compareKeys(a, b types.NamespacedName) int {
	return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}
