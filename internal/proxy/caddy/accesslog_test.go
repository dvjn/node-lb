package caddy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
	"github.com/dvjn/node-lb/internal/proxy/gatewayapi"
)

// Invariant: each request is logged once, with the setting of the route that
// served it, and a changed annotation counts from the next config on.
func TestAccessLogSettings(t *testing.T) {
	f, reload := startEdge(t, caddyconfig.Options{}, func(w http.ResponseWriter, r *http.Request) {})
	type logged struct {
		Logger, URI string
		Headers     map[string][]string
	}
	sent := 0
	request := func(host, path string) logged {
		t.Helper()
		sent++
		id := fmt.Sprintf("setting-%d", sent)
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s/%s?code=s3cret", f.ports["a-http"], path, id), nil)
		req.Host = host
		req.Header.Set("User-Agent", "test")
		req.Header.Set("X-Request-Id", "7")
		req.Header.Set("Authorization", "Bearer s3cret")
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		var found []logged
		waitUntil(t, "the log line of "+id, func() bool {
			found = nil
			for _, line := range stdout() {
				var e struct {
					Logger  string
					Request struct {
						URI     string
						Headers map[string][]string
					}
				}
				if json.Unmarshal([]byte(line), &e) == nil && strings.Contains(e.Request.URI, id) {
					found = append(found, logged{e.Logger, strings.Replace(e.Request.URI, "/"+id, "", 1), e.Request.Headers})
				}
			}
			return len(found) > 0
		})
		if len(found) != 1 {
			t.Fatalf("%s is logged %d times: %+v", id, len(found), found)
		}
		return found[0]
	}
	check := func(what, host, path string, want logged) {
		t.Helper()
		if got := request(host, path); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", what, got, want)
		}
	}
	const logger = "http.log.access.default:80"
	agent := map[string][]string{"User-Agent": {"test"}}
	hidden := logged{logger, "?REDACTED", agent}

	check("nothing set", "same.example", "", hidden)

	annotations := map[string]string{gatewayapi.AccessLogQueryAnnotation: "true", gatewayapi.AccessLogHeadersAnnotation: "X-Request-Id,Authorization"}
	f.adjust = func(s *gatewayapi.Snapshot) {
		for _, r := range s.HTTPRoutes {
			if r.Name != "same-a" {
				continue
			}
			other := *r.DeepCopy()
			other.Name = "verbose"
			other.Annotations = annotations
			other.Spec.Rules[0].Matches = []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr.To(gatewayv1.PathMatchPathPrefix), Value: ptr.To("/verbose")}}}
			s.HTTPRoutes = append(s.HTTPRoutes, other)
			break
		}
	}
	reload()
	check("the annotated route", "same.example", "/verbose", logged{logger + ".custom1", "/verbose?code=s3cret",
		map[string][]string{"X-Request-Id": {"7"}, "Authorization": {"REDACTED"}}})
	check("another route on the host", "same.example", "", hidden)
	check("a host without a route", "nothing.example", "", hidden)

	annotations = map[string]string{gatewayapi.AccessLogQueryAnnotation: "yes", gatewayapi.AccessLogHeadersAnnotation: ""}
	reload()
	check("a wrong value, and no headers", "same.example", "/verbose", logged{logger + ".custom1", "/verbose?REDACTED", map[string][]string{}})

	annotations = nil
	reload()
	check("annotations removed", "same.example", "/verbose", logged{logger, "/verbose?REDACTED", agent})

	f.adjust = func(s *gatewayapi.Snapshot) {
		s.Gateways[0].Annotations = map[string]string{gatewayapi.AccessLogQueryAnnotation: "true"}
		for i := range s.HTTPRoutes {
			if s.HTTPRoutes[i].Name == "same-a" {
				s.HTTPRoutes[i].Annotations = map[string]string{gatewayapi.AccessLogQueryAnnotation: "false"}
			}
		}
	}
	reload()
	check("no route, on an annotated Gateway", "nothing.example", "", logged{logger + ".custom1", "?code=s3cret", agent})
	check("a route back to the default", "same.example", "", hidden)
}
