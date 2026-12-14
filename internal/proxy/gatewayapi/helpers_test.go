package gatewayapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"maps"
	"math/big"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/dvjn/node-lb/internal/domain"
	"github.com/dvjn/node-lb/internal/endpoints"
	"github.com/dvjn/node-lb/internal/proxy"
)

var (
	testOptions      = Options{ControllerName: DefaultControllerName}
	testProxyOptions = proxy.Options{Namespace: "node-lb-system"}
)

var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func ourClass() gatewayv1.GatewayClass {
	return gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "node-lb", Generation: 1},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: DefaultControllerName},
	}
}

func httpListener(name string, port int32, hostname string) gatewayv1.Listener {
	listener := gatewayv1.Listener{Name: gatewayv1.SectionName(name), Port: port, Protocol: gatewayv1.HTTPProtocolType}
	if hostname != "" {
		listener.Hostname = ptr.To(gatewayv1.Hostname(hostname))
	}
	return listener
}

func httpsListener(name string, port int32, hostname, secret string) gatewayv1.Listener {
	listener := httpListener(name, port, hostname)
	listener.Protocol = gatewayv1.HTTPSProtocolType
	listener.TLS = &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: gatewayv1.ObjectName(secret)}}}
	return listener
}

// gateway builds a Gateway created age seconds after the epoch.
func gateway(namespace, name, group string, age int, listeners ...gatewayv1.Listener) gatewayv1.Gateway {
	g := gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Generation: 2,
			CreationTimestamp: metav1.NewTime(epoch.Add(time.Duration(age) * time.Second))},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "node-lb", Listeners: listeners},
	}
	if group != "" {
		g.Spec.Infrastructure = &gatewayv1.GatewayInfrastructure{
			Labels: map[gatewayv1.LabelKey]gatewayv1.LabelValue{domain.GroupLabel: gatewayv1.LabelValue(group)}}
	}
	return g
}

func parent(namespace, name string) gatewayv1.ParentReference {
	ref := gatewayv1.ParentReference{Name: gatewayv1.ObjectName(name)}
	if namespace != "" {
		ref.Namespace = ptr.To(gatewayv1.Namespace(namespace))
	}
	return ref
}

func backend(name string, port int32) gatewayv1.HTTPBackendRef {
	return gatewayv1.HTTPBackendRef{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
		Name: gatewayv1.ObjectName(name), Port: ptr.To(port)}}}
}

func route(namespace, name string, hostnames []string, parents []gatewayv1.ParentReference, rules ...gatewayv1.HTTPRouteRule) gatewayv1.HTTPRoute {
	r := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Generation: 3,
			CreationTimestamp: metav1.NewTime(epoch)},
		Spec: gatewayv1.HTTPRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: parents}, Rules: rules},
	}
	for _, hostname := range hostnames {
		r.Spec.Hostnames = append(r.Spec.Hostnames, gatewayv1.Hostname(hostname))
	}
	return r
}

func backendRule(backends ...gatewayv1.HTTPBackendRef) gatewayv1.HTTPRouteRule {
	return gatewayv1.HTTPRouteRule{BackendRefs: backends}
}

func pathRule(pathType gatewayv1.PathMatchType, value string, backends ...gatewayv1.HTTPBackendRef) gatewayv1.HTTPRouteRule {
	return gatewayv1.HTTPRouteRule{
		Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr.To(pathType), Value: ptr.To(value)}}},
		BackendRefs: backends,
	}
}

func service(namespace, name string, port int32, targetPortName string) corev1.Service {
	return corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{{Name: targetPortName, Port: port, Protocol: corev1.ProtocolTCP}}},
	}
}

func slice(namespace, serviceName, sliceName, portName string, port int32, addresses ...string) discoveryv1.EndpointSlice {
	s := discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: namespace, Name: sliceName, Labels: map[string]string{endpoints.ServiceNameLabel: serviceName}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: ptr.To(portName), Port: ptr.To(port)}},
	}
	for _, address := range addresses {
		s.Endpoints = append(s.Endpoints, discoveryv1.Endpoint{Addresses: []string{address}})
	}
	return s
}

func groupService(group string, ports map[int32]int32) corev1.Service {
	svc := corev1.Service{ObjectMeta: metav1.ObjectMeta{
		Namespace: testProxyOptions.Namespace, Name: proxy.ServiceName(group),
		Labels: map[string]string{proxy.ManagedByLabel: proxy.ManagedByValue},
	}}
	for _, port := range slices.Sorted(maps.Keys(ports)) {
		svc.Spec.Ports = append(svc.Spec.Ports, corev1.ServicePort{Port: port, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromInt32(ports[port])})
	}
	return svc
}

func tlsSecret(t *testing.T, namespace, name string, hosts ...string) corev1.Secret {
	t.Helper()
	cert, key := selfSigned(t, hosts...)
	return corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: cert, corev1.TLSPrivateKeyKey: key},
	}
}

func selfSigned(t *testing.T, hosts ...string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func key(namespace, name string) types.NamespacedName {
	return types.NamespacedName{Namespace: namespace, Name: name}
}

func findGateway(t *testing.T, m Model, namespace, name string) *Gateway {
	t.Helper()
	for _, g := range m.Gateways {
		if g.Key == key(namespace, name) {
			return g
		}
	}
	t.Fatalf("gateway %s/%s not in model", namespace, name)
	return nil
}

func findListener(t *testing.T, g *Gateway, name string) *Listener {
	t.Helper()
	for _, l := range g.Listeners {
		if string(l.Name) == name {
			return l
		}
	}
	t.Fatalf("listener %s not in gateway %s", name, g.Key)
	return nil
}

func findRoute(t *testing.T, m Model, namespace, name string) *Route {
	t.Helper()
	for _, r := range m.Routes {
		if r.Key == key(namespace, name) {
			return r
		}
	}
	t.Fatalf("route %s/%s not in model", namespace, name)
	return nil
}
