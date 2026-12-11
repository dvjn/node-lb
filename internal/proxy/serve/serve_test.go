package serve

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/dvjn/node-lb/internal/domain"
	"github.com/dvjn/node-lb/internal/endpoints"
	"github.com/dvjn/node-lb/internal/proxy"
	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
	"github.com/dvjn/node-lb/internal/proxy/gatewayapi"
)

var (
	options      = gatewayapi.Options{ControllerName: gatewayapi.DefaultControllerName}
	proxyOptions = proxy.Options{Namespace: "node-lb-system"}
)

type recordingLoader struct {
	configs [][]byte
}

func (l *recordingLoader) Load(config []byte) error {
	l.configs = append(l.configs, config)
	return nil
}

func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, discoveryv1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func objects() []client.Object {
	return []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "node-lb", Generation: 1},
			Spec: gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.DefaultControllerName}},
		&gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", Generation: 1, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.GatewaySpec{GatewayClassName: "node-lb",
				Infrastructure: &gatewayv1.GatewayInfrastructure{Labels: map[gatewayv1.LabelKey]gatewayv1.LabelValue{domain.GroupLabel: "public"}},
				Listeners:      []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}},
		},
		&gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "app", Generation: 1},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "web"}}},
				Hostnames:       []gatewayv1.Hostname{"app.example"},
				Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
					BackendObjectReference: gatewayv1.BackendObjectReference{Name: "app", Port: ptr.To(int32(80))}}}}}},
			},
		},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "app"},
			Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 80}}}},
		&discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Namespace: "apps", Name: "app-1", Labels: map[string]string{endpoints.ServiceNameLabel: "app"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Name: ptr.To("http"), Port: ptr.To(int32(8080))}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}}},
		},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "node-lb-system", Name: "unrelated",
			Labels: map[string]string{"app": "x"}}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer}},
	}
}

type writes struct {
	count  int
	failOn func(client.ObjectList) bool
}

func newClient(t *testing.T, w *writes, objs ...client.Object) client.Client {
	t.Helper()
	count := func() { w.count++ }
	return fake.NewClientBuilder().
		WithScheme(newScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(&gatewayv1.GatewayClass{}, &gatewayv1.Gateway{}, &gatewayv1.HTTPRoute{}, &corev1.Service{}).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if w.failOn != nil && w.failOn(list) {
					return errors.New("injected list failure")
				}
				return c.List(ctx, list, opts...)
			},
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				count()
				return c.Create(ctx, obj, opts...)
			},
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				count()
				return c.Update(ctx, obj, opts...)
			},
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				count()
				return c.Patch(ctx, obj, patch, opts...)
			},
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				count()
				return c.Delete(ctx, obj, opts...)
			},
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				count()
				return c.SubResource(sub).Update(ctx, obj, opts...)
			},
			SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				count()
				return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
			},
		}).Build()
}

func TestServeLoadsTheRenderedConfigWithoutWriting(t *testing.T) {
	const published = 12345
	groupService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: proxyOptions.Namespace, Name: proxy.ServiceName("public"),
			Labels: map[string]string{proxy.ManagedByLabel: proxy.ManagedByValue}},
		Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, Ports: []corev1.ServicePort{
			{Name: "tcp-80", Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromInt32(published)}}},
	}
	w := &writes{}
	c := newClient(t, w, append(objects(), groupService)...)

	loader := &recordingLoader{}
	serve := &Reconciler{Client: c, Loader: loader, Options: options, Proxy: proxyOptions, Caddy: caddyconfig.Options{DataDir: "/data"}}
	if _, err := serve.Reconcile(context.Background(), ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	if w.count != 0 {
		t.Errorf("the serve reconciler made %d writes", w.count)
	}
	if len(loader.configs) != 1 {
		t.Fatalf("loaded %d configs, want 1", len(loader.configs))
	}
	config := string(loader.configs[0])
	if !strings.Contains(config, fmt.Sprintf(`":%d"`, published)) || !strings.Contains(config, "10.0.0.1:8080") {
		t.Errorf("the config does not serve the route on the published internal port %d: %s", published, config)
	}
}

func TestServeReportsAnUnservedProtectedGroupOnce(t *testing.T) {
	groupService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: proxyOptions.Namespace, Name: proxy.ServiceName("public"),
			Labels: map[string]string{proxy.ManagedByLabel: proxy.ManagedByValue}},
		Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, Ports: []corev1.ServicePort{
			{Name: "tcp-80", Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromInt32(12345)}}},
	}
	var logged []string
	ctx := logr.NewContext(context.Background(), funcr.New(func(prefix, args string) { logged = append(logged, args) }, funcr.Options{}))
	serve := &Reconciler{Client: newClient(t, &writes{}, append(objects(), groupService)...), Loader: &recordingLoader{},
		Options: options, Proxy: proxyOptions, Caddy: caddyconfig.Options{DataDir: "/data", CrowdSec: &caddyconfig.CrowdSec{
			APIURL: "http://lapi:8080", APIKey: "{env.KEY}", Groups: []string{"public", "pubic"}}}}
	for range 2 {
		if _, err := serve.Reconcile(ctx, ctrl.Request{}); err != nil {
			t.Fatal(err)
		}
	}
	if len(logged) != 1 || !strings.Contains(logged[0], `"group"="pubic"`) {
		t.Errorf("logged %q, want one warning for pubic", logged)
	}
}

// Invariant: a failed List never produces a load, so a pod keeps its last
// config instead of serving a partial one.
func TestServeDoesNotLoadAfterAFailedList(t *testing.T) {
	w := &writes{failOn: func(list client.ObjectList) bool { _, ok := list.(*gatewayv1.HTTPRouteList); return ok }}
	loader := &recordingLoader{}
	serve := &Reconciler{Client: newClient(t, w, objects()...), Loader: loader, Options: options, Proxy: proxyOptions, Caddy: caddyconfig.Options{DataDir: "/data"}}
	if _, err := serve.Reconcile(context.Background(), ctrl.Request{}); err == nil {
		t.Error("reconcile reported success after a failed List")
	}
	if len(loader.configs) != 0 {
		t.Error("Caddy was loaded from a partial view")
	}
}
