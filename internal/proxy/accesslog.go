package proxy

// AccessLog is what the access log keeps of a request besides the fields
// that never hold secrets.
type AccessLog struct {
	// Query logs the query as sent.
	Query bool
	// Headers are the only request and response headers logged, in canonical
	// form.
	Headers []string
}

// DefaultAccessLog hides the query, and keeps the headers CrowdSec reads and
// two that never hold secrets.
func DefaultAccessLog() AccessLog {
	return AccessLog{Headers: []string{"User-Agent", "Content-Type", "Content-Length", "Www-Authenticate"}}
}
