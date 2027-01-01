package gatewayapi

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/dvjn/node-lb/internal/proxy"
)

// plannedLogs returns the access log setting of each host and route by
// "port hostname" and "port hostname route".
func plannedLogs(m Model) map[string]string {
	describe := func(log *proxy.AccessLog) string {
		if log == nil {
			return "default"
		}
		return fmt.Sprintf("query=%t headers=%s", log.Query, strings.Join(log.Headers, ","))
	}
	logs := map[string]string{}
	for _, group := range m.Plan().Groups {
		for _, server := range group.Servers {
			for _, host := range server.Hosts {
				at := fmt.Sprintf("%d %s", server.Port, host.Hostname)
				logs[at] = describe(host.AccessLog)
				for _, r := range host.Routes {
					logs[at+" "+r.Source.Name] = describe(r.AccessLog)
				}
			}
		}
	}
	return logs
}

func TestAccessLogSettings(t *testing.T) {
	const defaults = "User-Agent,Content-Type,Content-Length,Www-Authenticate"
	both := func(query, headers string) map[string]string {
		return map[string]string{AccessLogQueryAnnotation: query, AccessLogHeadersAnnotation: headers}
	}
	for name, tc := range map[string]struct {
		class, gateway, route map[string]string
		wantHost, wantRoute   string
	}{
		"nothing set":             {wantHost: "default", wantRoute: "default"},
		"other annotations":       {route: map[string]string{"example.com/a": "b"}, wantHost: "default", wantRoute: "default"},
		"class reaches the route": {class: both("true", "x-id"), wantHost: "query=true headers=X-Id", wantRoute: "query=true headers=X-Id"},
		"Gateway over class":      {class: both("true", "X-Id"), gateway: both("false", "X-B, x-a,X-B"), wantHost: "query=false headers=X-A,X-B", wantRoute: "query=false headers=X-A,X-B"},
		"route over Gateway":      {gateway: both("false", "X-Id"), route: both("true", "User-Agent"), wantHost: "query=false headers=X-Id", wantRoute: "query=true headers=User-Agent"},
		"each annotation by itself": {class: map[string]string{AccessLogHeadersAnnotation: "X-Id"}, route: map[string]string{AccessLogQueryAnnotation: "true"},
			wantHost: "query=false headers=X-Id", wantRoute: "query=true headers=X-Id"},
		"no headers": {route: map[string]string{AccessLogHeadersAnnotation: ""}, wantHost: "default", wantRoute: "query=false headers="},
		"wrong values keep the level above": {class: both("true", "X-Id"), gateway: both("yes", "X Id"), route: both("True", "a,b:c"),
			wantHost: "query=true headers=X-Id", wantRoute: "query=true headers=X-Id"},
		"wrong values on every level":     {class: both("", "ü"), gateway: both("1", "X Id"), route: both("True", "a,b:c"), wantHost: "default", wantRoute: "default"},
		"one wrong value keeps the other": {route: both("true", "X Id"), wantHost: "default", wantRoute: "query=true headers=" + defaults},
	} {
		t.Run(name, func(t *testing.T) {
			class, gw, r := ourClass(), gateway("apps", "web", "", 0, httpListener("http", 80, "")), route("apps", "app", nil, []gatewayv1.ParentReference{parent("", "web")}, backendRule())
			class.Annotations, gw.Annotations, r.Annotations = tc.class, tc.gateway, tc.route
			got := plannedLogs(Resolve(Snapshot{GatewayClasses: []gatewayv1.GatewayClass{class}, Gateways: []gatewayv1.Gateway{gw}, HTTPRoutes: []gatewayv1.HTTPRoute{r}}, testOptions))
			if want := map[string]string{"80 ": tc.wantHost, "80  app": tc.wantRoute}; !reflect.DeepEqual(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// Invariant: on a port that Gateways share, each serves its own hostnames
// with its own settings, and a listener that loses its place changes nothing.
func TestAccessLogSettingsOnASharedPort(t *testing.T) {
	classes := []gatewayv1.GatewayClass{ourClass(), ourClass()}
	classes[1].Name = "verbose"
	classes[1].Annotations = map[string]string{AccessLogQueryAnnotation: "true"}
	gateways := []gatewayv1.Gateway{
		gateway("apps", "plain", "", 0, httpListener("http", 80, "plain.example")),
		gateway("apps", "own", "", 1, httpListener("http", 80, "own.example")),
		gateway("apps", "other-class", "", 2, httpListener("http", 80, "other.example")),
		gateway("apps", "late", "", 3, httpListener("http", 80, "plain.example")),
	}
	gateways[1].Annotations = map[string]string{AccessLogHeadersAnnotation: "X-Id"}
	gateways[2].Spec.GatewayClassName = "verbose"
	gateways[3].Annotations = map[string]string{AccessLogQueryAnnotation: "true"}
	shared := route("apps", "app", nil, []gatewayv1.ParentReference{parent("", "plain"), parent("", "own"), parent("", "other-class"), parent("", "late")}, backendRule())
	got := plannedLogs(Resolve(Snapshot{GatewayClasses: classes, Gateways: gateways, HTTPRoutes: []gatewayv1.HTTPRoute{shared}}, testOptions))
	verbose := "query=true headers=User-Agent,Content-Type,Content-Length,Www-Authenticate"
	want := map[string]string{
		"80 plain.example": "default", "80 plain.example app": "default",
		"80 own.example": "query=false headers=X-Id", "80 own.example app": "query=false headers=X-Id",
		"80 other.example": verbose, "80 other.example app": verbose,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Invariant: a value that is ignored shows on the object that holds it, and
// does not make the object refused.
func TestIgnoredSettingsAreReported(t *testing.T) {
	class, gw, r := ourClass(), gateway("apps", "web", "", 0, httpListener("http", 80, "")), route("apps", "app", nil, []gatewayv1.ParentReference{parent("", "web")}, backendRule())
	class.Annotations = map[string]string{AccessLogQueryAnnotation: "class-value"}
	gw.Annotations = map[string]string{AccessLogHeadersAnnotation: "gateway value"}
	r.Annotations = map[string]string{AccessLogQueryAnnotation: strings.Repeat("long", 20000), AccessLogHeadersAnnotation: "route value"}
	m := Resolve(Snapshot{GatewayClasses: []gatewayv1.GatewayClass{class}, Gateways: []gatewayv1.Gateway{gw}, HTTPRoutes: []gatewayv1.HTTPRoute{r}}, testOptions)
	for what, tc := range map[string]struct {
		message string
		want    []string
	}{
		"class":   {meta.FindStatusCondition(ClassConditions(m.Classes["node-lb"]), "Accepted").Message, []string{AccessLogQueryAnnotation, "class-value"}},
		"Gateway": {meta.FindStatusCondition(GatewayStatus(findGateway(t, m, "apps", "web"), nil, false).Conditions, "Accepted").Message, []string{AccessLogHeadersAnnotation, "gateway value"}},
		"route":   {meta.FindStatusCondition(RouteParents(findRoute(t, m, "apps", "app"), DefaultControllerName)[0].Conditions, "Accepted").Message, []string{AccessLogQueryAnnotation, "longlong", "route value"}},
	} {
		for _, want := range tc.want {
			if !strings.Contains(tc.message, want) || len(tc.message) > 1000 {
				t.Errorf("%s: message = %.200q, want it to name %q", what, tc.message, want)
			}
		}
	}
	if !m.Classes["node-lb"].Accepted || !findGateway(t, m, "apps", "web").Served() || !findRoute(t, m, "apps", "app").Parents[0].Accepted {
		t.Error("a wrong value made an object refused")
	}
}

func TestResponseHeaderSettings(t *testing.T) {
	inherited := map[string]string{"X-Class": "1"}
	type settings struct {
		value   string
		want    map[string]string
		ignored string
	}
	cases := map[string]settings{
		"replaces the class's": {value: "strict-transport-security: max-age=1; preload\n\n  X-Content-Type-Options:nosniff  ",
			want: map[string]string{"Strict-Transport-Security": "max-age=1; preload", "X-Content-Type-Options": "nosniff"}},
		"empty adds none":       {value: "", want: map[string]string{}},
		"no value":              {value: "X-A: b\nX-B", want: inherited, ignored: "Name: value"},
		"name with a space":     {value: "X A: b", want: inherited, ignored: "Name: value"},
		"Caddy placeholder":     {value: "X-A: {env.SECRET}", want: inherited, ignored: "{ or }"},
		"the same header twice": {value: "X-A: b\nx-a: c", want: inherited, ignored: "twice"},
	}
	for _, name := range []string{"content-length", "TRANSFER-ENCODING", "Connection", "Content-Encoding", "Trailer", "Upgrade", "Set-Cookie"} {
		cases["refuses "+name] = settings{value: "X-A: b\n" + name + ": 5", want: inherited, ignored: "belongs to each response"}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			class, gw := ourClass(), gateway("apps", "web", "", 0, httpListener("http", 80, ""))
			class.Annotations = map[string]string{ResponseHeadersAnnotation: "X-Class: 1"}
			gw.Annotations = map[string]string{ResponseHeadersAnnotation: tc.value}
			sibling := gateway("apps", "sibling", "", 1, httpListener("http", 81, ""))
			m := Resolve(Snapshot{GatewayClasses: []gatewayv1.GatewayClass{class}, Gateways: []gatewayv1.Gateway{gw, sibling}}, testOptions)
			servers := m.Plan().Groups[0].Servers
			if got := servers[0].Hosts[0].ResponseHeaders; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("headers = %v, want %v", got, tc.want)
			}
			if got := servers[1].Hosts[0].ResponseHeaders; !reflect.DeepEqual(got, inherited) {
				t.Errorf("the class's other Gateway got %v", got)
			}
			if got := findGateway(t, m, "apps", "web"); !got.Served() || (tc.ignored == "") != (got.Message == "") || !strings.Contains(got.Message, tc.ignored) {
				t.Errorf("message = %q, want %q", got.Message, tc.ignored)
			}
		})
	}
	r := route("apps", "app", nil, []gatewayv1.ParentReference{parent("", "web")}, backendRule())
	r.Annotations = map[string]string{ResponseHeadersAnnotation: "X-A: b"}
	m := Resolve(Snapshot{GatewayClasses: []gatewayv1.GatewayClass{ourClass()}, Gateways: []gatewayv1.Gateway{gateway("apps", "web", "", 0, httpListener("http", 80, ""))},
		HTTPRoutes: []gatewayv1.HTTPRoute{r}}, testOptions)
	if p := findRoute(t, m, "apps", "app").Parents[0]; !p.Accepted || !strings.Contains(p.Message, "only a GatewayClass or Gateway") {
		t.Errorf("route: %+v", p)
	}
}
