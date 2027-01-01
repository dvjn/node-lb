package caddy

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	caddyv2 "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/logging"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func init() {
	caddyv2.RegisterModule(headerAllowList{})
	caddyv2.RegisterModule(secretQuery{})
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

// secretQuery is a log filter that masks the values of secret query
// parameters and leaves every other byte of the address as it was sent.
type secretQuery struct{}

func (secretQuery) CaddyModule() caddyv2.ModuleInfo {
	return caddyv2.ModuleInfo{
		ID:  "caddy.logging.encoders.filter.secret_query",
		New: func() caddyv2.Module { return new(secretQuery) },
	}
}

func (secretQuery) Filter(in zapcore.Field) zapcore.Field {
	in.String = maskQuery(in.String)
	return in
}

func maskQuery(uri string) string {
	path, query, found := strings.Cut(uri, "?")
	if !found {
		return uri
	}
	parameters := strings.Split(query, "&")
	for i, parameter := range parameters {
		name, value, _ := strings.Cut(parameter, "=")
		if value != "" && (secretName(name) || holdsSecret(value)) {
			parameters[i] = name + "=REDACTED"
		}
	}
	return path + "?" + strings.Join(parameters, "&")
}

// maxDecoding bounds how often a name or value is percent-decoded.
const maxDecoding = 4

// secretWord matches one part of a parameter name, such as user and password
// in user[password], that says the parameter holds a secret.
var secretWord = regexp.MustCompile(`(?i)(?:^(?:code|state)|(?:^|[_-])code|authcode|otp|assertion|samlresponse|` +
	`(?:key|token|secret|password|passwd|pwd|pass|auth|authorization|signature|sig|credentials?|session|jwt|ticket)(?:[_-]?(?:hint|id))?)$`)

func secretName(name string) bool {
	for range maxDecoding {
		if slices.ContainsFunc(strings.FieldsFunc(name, func(r rune) bool { return strings.ContainsRune("[]. +", r) }), secretWord.MatchString) {
			return true
		}
		decoded := percentDecode(name)
		if decoded == name {
			break
		}
		name = decoded
	}
	return false
}

// holdsSecret reports whether a value is itself an address or a query with a
// secret parameter.
func holdsSecret(value string) bool {
	for range maxDecoding {
		for _, part := range strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune("?&#;", r) }) {
			if name, inner, found := strings.Cut(part, "="); found && inner != "" && secretName(name) {
				return true
			}
		}
		decoded := percentDecode(value)
		if decoded == value {
			break
		}
		value = decoded
	}
	return false
}

// percentDecode decodes what it can and keeps malformed escapes, which
// url.QueryUnescape refuses.
func percentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(c))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var (
	_ logging.LogFieldFilter = headerAllowList{}
	_ logging.LogFieldFilter = secretQuery{}
)
