package gatewayapi

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"

	"github.com/dvjn/node-lb/internal/proxy"
)

// Annotations that set how traffic is served. The one closest to the app
// counts: the HTTPRoute's, then its Gateway's, then the GatewayClass's.
const (
	AccessLogQueryAnnotation   = "node-lb.dvjn.dev/access-log-query"
	AccessLogHeadersAnnotation = "node-lb.dvjn.dev/access-log-headers"

	// ResponseHeadersAnnotation has no meaning on an HTTPRoute.
	ResponseHeadersAnnotation = "node-lb.dvjn.dev/default-response-headers"
)

// overrideAccessLog returns inherited with what annotations change in it, and
// a message about each value it ignored. Nil is the built-in default.
func overrideAccessLog(inherited *proxy.AccessLog, annotations map[string]string) (*proxy.AccessLog, string) {
	log := proxy.DefaultAccessLog()
	if inherited != nil {
		log = *inherited
	}
	changed := false
	var ignored []string
	if value, set := annotations[AccessLogQueryAnnotation]; set {
		if value == "true" || value == "false" {
			log.Query, changed = value == "true", true
		} else {
			ignored = append(ignored, fmt.Sprintf(`%s is ignored: %.40q is neither "true" nor "false"`, AccessLogQueryAnnotation, value))
		}
	}
	if value, set := annotations[AccessLogHeadersAnnotation]; set {
		if headers, invalid := headerNames(value); invalid == "" {
			log.Headers, changed = headers, true
		} else {
			ignored = append(ignored, fmt.Sprintf("%s is ignored: %.40q is not a header name", AccessLogHeadersAnnotation, invalid))
		}
	}
	if !changed {
		return inherited, strings.Join(ignored, "; ")
	}
	return &log, strings.Join(ignored, "; ")
}

// refusedResponseHeaders describe one response's body, connection or client, so
// a shared value would break it.
var refusedResponseHeaders = []string{
	"Connection", "Content-Encoding", "Content-Length", "Set-Cookie", "Trailer", "Transfer-Encoding", "Upgrade",
}

// overrideResponseHeaders returns the headers annotations set, or inherited
// without any, and a message when it ignored them.
func overrideResponseHeaders(inherited map[string]string, annotations map[string]string) (map[string]string, string) {
	value, set := annotations[ResponseHeadersAnnotation]
	if !set {
		return inherited, ""
	}
	headers := map[string]string{}
	for line := range strings.Lines(value) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		name, value, found := strings.Cut(line, ":")
		name, value = http.CanonicalHeaderKey(strings.TrimSpace(name)), strings.TrimSpace(value)
		problem := ""
		switch _, repeated := headers[name]; {
		case !found || value == "" || !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value):
			problem = "is not 'Name: value'"
		case slices.Contains(refusedResponseHeaders, name):
			problem = "sets a header that belongs to each response"
		case strings.ContainsAny(value, "{}"):
			problem = "holds { or }"
		case repeated:
			problem = "sets a header twice"
		}
		if problem != "" {
			return inherited, fmt.Sprintf("%s is ignored: %.40q %s", ResponseHeadersAnnotation, line, problem)
		}
		headers[name] = value
	}
	return headers, ""
}

// joinMessages joins the messages that are not empty.
func joinMessages(messages ...string) string {
	return strings.Join(slices.DeleteFunc(messages, func(m string) bool { return m == "" }), "; ")
}

// headerNames returns the names in a comma-separated list, or the first entry
// that is not one.
func headerNames(list string) (names []string, invalid string) {
	for name := range strings.SplitSeq(list, ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		if !httpguts.ValidHeaderFieldName(name) {
			return nil, name
		}
		names = append(names, http.CanonicalHeaderKey(name))
	}
	slices.Sort(names)
	return slices.Compact(names), ""
}
