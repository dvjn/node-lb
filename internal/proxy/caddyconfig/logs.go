package caddyconfig

// loggedHeaders are what CrowdSec reads, and two that never hold secrets.
var loggedHeaders = []string{"User-Agent", "Content-Type", "Content-Length", "Www-Authenticate"}

// withoutSecrets encodes log entries as JSON. Headers and queries can hold
// secrets under any name, so only loggedHeaders are kept and no query is.
func withoutSecrets() *logModule {
	headers := logFilter{Filter: "header_allow_list", Names: loggedHeaders}
	return &logModule{Format: "filter", Fields: map[string]logFilter{
		"request>headers": headers,
		"request>uri":     {Filter: "regexp", Regexp: `(?i)(?:[?#]|%3f).*`, Value: "?REDACTED"},
		"resp_headers":    headers,
	}}
}
