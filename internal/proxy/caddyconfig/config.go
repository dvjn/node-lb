// Package caddyconfig renders a serving plan as Caddy JSON.
package caddyconfig

type config struct {
	Admin   admin   `json:"admin"`
	Logging logging `json:"logging"`
	Storage storage `json:"storage"`
	Apps    apps    `json:"apps"`
}

type admin struct {
	Disabled bool        `json:"disabled"`
	Config   adminConfig `json:"config"`
}

type adminConfig struct {
	Persist bool `json:"persist"`
}

type logging struct {
	Logs map[string]logConfig `json:"logs"`
}

type logConfig struct {
	Writer  *logModule `json:"writer,omitempty"`
	Encoder *logModule `json:"encoder,omitempty"`
	Include []string   `json:"include,omitempty"`
	Exclude []string   `json:"exclude,omitempty"`
}

type logModule struct {
	Output string `json:"output,omitempty"`
	Format string `json:"format,omitempty"`

	Fields map[string]logFilter `json:"fields,omitempty"`
}

type logFilter struct {
	Filter string   `json:"filter"`
	Names  []string `json:"names,omitempty"`
	Regexp string   `json:"regexp,omitempty"`
	Value  string   `json:"value,omitempty"`
}

type storage struct {
	Module string `json:"module"`
	Root   string `json:"root"`
}

type apps struct {
	HTTP     httpApp      `json:"http"`
	TLS      tlsApp       `json:"tls"`
	CrowdSec *crowdSecApp `json:"crowdsec,omitempty"`
}

type crowdSecApp struct {
	APIURL          string `json:"api_url"`
	APIKey          string `json:"api_key"`
	TickerInterval  string `json:"ticker_interval,omitempty"`
	AppSecURL       string `json:"appsec_url,omitempty"`
	AppSecMaxBody   int    `json:"appsec_max_body_bytes,omitempty"`
	EnableStreaming bool   `json:"enable_streaming"`
	EnableHardFails bool   `json:"enable_hard_fails"`
	AppSecFailOpen  bool   `json:"appsec_fail_open"`
}

type httpApp struct {
	GracePeriod string             `json:"grace_period"`
	Servers     map[string]*server `json:"servers"`
}

type server struct {
	Listen                []string    `json:"listen"`
	Protocols             []string    `json:"protocols"`
	AutomaticHTTPS        autoHTTPS   `json:"automatic_https"`
	TrustedProxies        *ipRanges   `json:"trusted_proxies,omitempty"`
	TrustedProxiesStrict  int         `json:"trusted_proxies_strict,omitempty"`
	StrictSNIHost         bool        `json:"strict_sni_host,omitempty"`
	TLSConnectionPolicies []tlsPolicy `json:"tls_connection_policies,omitempty"`
	Routes                []route     `json:"routes"`
	Logs                  serverLogs  `json:"logs"`
}

type ipRanges struct {
	Source string   `json:"source"`
	Ranges []string `json:"ranges"`
}

type serverLogs struct {
	DefaultLoggerName string `json:"default_logger_name"`
}

type autoHTTPS struct {
	Disable bool `json:"disable"`
}

type tlsPolicy struct {
	CertificateSelection certificateSelection `json:"certificate_selection"`
}

type certificateSelection struct {
	AnyTag []string `json:"any_tag"`
}

type route struct {
	Match    []matcher `json:"match,omitempty"`
	Handle   []handler `json:"handle"`
	Terminal bool      `json:"terminal,omitempty"`
}

type matcher struct {
	Host         []string                 `json:"host,omitempty"`
	HeaderRegexp map[string]regexpMatcher `json:"header_regexp,omitempty"`
	PathRegexp   *regexpMatcher           `json:"path_regexp,omitempty"`
	RemoteIP     *remoteIP                `json:"remote_ip,omitempty"`
	Not          []matcher                `json:"not,omitempty"`
}

type remoteIP struct {
	Ranges []string `json:"ranges"`
}

type regexpMatcher struct {
	Pattern string `json:"pattern"`
}

// handler holds the fields of the subroute, static_response, headers, vars
// and reverse_proxy handlers; each renders only its own. The crowdsec and
// appsec handlers have no fields.
type handler struct {
	Handler string `json:"handler"`

	Routes []route `json:"routes,omitempty"`

	StatusCode int `json:"status_code,omitempty"`
	Headers    any `json:"headers,omitempty"` // map[string][]string, or *proxyHeaders

	Request  *headerOps       `json:"request,omitempty"`
	Response *responseHeaders `json:"response,omitempty"`

	Upstreams     []upstream     `json:"upstreams,omitempty"`
	LoadBalancing *loadBalancing `json:"load_balancing,omitempty"`
	HealthChecks  *healthChecks  `json:"health_checks,omitempty"`
	Transport     *transport     `json:"transport,omitempty"`

	StreamCloseDelay string `json:"stream_close_delay,omitempty"`

	AccessLoggerNames []string `json:"access_logger_names,omitempty"`
}

type headerOps struct {
	Set    map[string][]string `json:"set,omitempty"`
	Delete []string            `json:"delete,omitempty"`
}

type proxyHeaders struct {
	Request headerOps `json:"request"`
}

type responseHeaders struct {
	Set      map[string][]string `json:"set"`
	Deferred bool                `json:"deferred"`
	Require  responseMatcher     `json:"require"`
}

type responseMatcher struct {
	StatusCode []int               `json:"status_code"`
	Headers    map[string][]string `json:"headers"`
}

type upstream struct {
	Dial string `json:"dial"`
}

type loadBalancing struct {
	SelectionPolicy selectionPolicy `json:"selection_policy"`
	Retries         int             `json:"retries"`
}

type selectionPolicy struct {
	Policy  string `json:"policy"`
	Weights []int  `json:"weights,omitempty"`
}

type healthChecks struct {
	Passive passiveHealthChecks `json:"passive"`
}

type passiveHealthChecks struct {
	FailDuration string `json:"fail_duration"`
	MaxFails     int    `json:"max_fails"`
}

type transport struct {
	Protocol  string    `json:"protocol"`
	KeepAlive keepAlive `json:"keep_alive"`
}

type keepAlive struct {
	IdleTimeout string `json:"idle_timeout"`
}

type tlsApp struct {
	Certificates        *certificates `json:"certificates,omitempty"`
	DisableOCSPStapling bool          `json:"disable_ocsp_stapling"`
	DisableStorageCheck bool          `json:"disable_storage_check"`
	DisableStorageClean bool          `json:"disable_storage_clean"`
}

type certificates struct {
	LoadPEM []pemCertificate `json:"load_pem"`
}

type pemCertificate struct {
	Certificate string   `json:"certificate"`
	Key         string   `json:"key"`
	Tags        []string `json:"tags"`
}
