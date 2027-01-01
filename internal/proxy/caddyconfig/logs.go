package caddyconfig

// secretQuery matches a query parameter whose name says it holds a secret,
// up to the end of its value.
const secretQuery = `(?i)([?&](?:code|[^=&]*(?:key|token|secret|password|passwd|pwd|pass|auth|authorization|signature|sig|credentials?|session|jwt|ticket)(?:_hint)?(?:\[[^=&]*\]|%5b[^=&]*)?)=)[^&]*`

// withoutSecrets encodes log entries as JSON, with the headers CrowdSec
// reads and no others, and without the values of secret query parameters.
func withoutSecrets() *logModule {
	return &logModule{Format: "filter", Fields: map[string]logFilter{
		"request>headers": {Filter: "header_allow_list", Names: []string{"Content-Length", "Content-Type", "User-Agent"}},
		"request>uri":     {Filter: "regexp", Regexp: secretQuery, Value: "${1}REDACTED"},
		"resp_headers":    {Filter: "header_allow_list", Names: []string{"Content-Length", "Content-Type", "Www-Authenticate"}},
	}}
}
