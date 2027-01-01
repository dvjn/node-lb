package caddy

import (
	"net/http"

	caddyv2 "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/logging"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func init() {
	caddyv2.RegisterModule(headerAllowList{})
}

// headerAllowList is a log filter that keeps only the named headers of a
// logged header object. Caddy's own filters can only remove headers by name,
// which misses the secret headers applications make up.
type headerAllowList struct {
	Names []string `json:"names"`
}

func (headerAllowList) CaddyModule() caddyv2.ModuleInfo {
	return caddyv2.ModuleInfo{
		ID:  "caddy.logging.encoders.filter.header_allow_list",
		New: func() caddyv2.Module { return new(headerAllowList) },
	}
}

// Filter drops a field that does not hold headers.
func (h headerAllowList) Filter(in zapcore.Field) zapcore.Field {
	logged, ok := in.Interface.(caddyhttp.LoggableHTTPHeader)
	if !ok {
		return zap.Skip()
	}
	kept := http.Header{}
	for _, name := range h.Names {
		if values, ok := logged.Header[http.CanonicalHeaderKey(name)]; ok {
			kept[http.CanonicalHeaderKey(name)] = values
		}
	}
	return zap.Object(in.Key, caddyhttp.LoggableHTTPHeader{Header: kept})
}

var _ logging.LogFieldFilter = headerAllowList{}
