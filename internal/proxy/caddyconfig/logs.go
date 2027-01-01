package caddyconfig

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dvjn/node-lb/internal/proxy"
)

// logEncoder encodes log entries as JSON. Headers and queries can hold
// secrets under any name, so it leaves out what keep does not ask for.
func logEncoder(keep proxy.AccessLog) *logModule {
	headers := logFilter{Filter: "header_allow_list", Names: keep.Headers}
	fields := map[string]logFilter{"request>headers": headers, "resp_headers": headers}
	if !keep.Query {
		fields["request>uri"] = logFilter{Filter: "regexp", Regexp: `(?i)(?:[?#]|%3f).*`, Value: "?REDACTED"}
	}
	return &logModule{Format: "filter", Fields: fields}
}

// accessLogs holds one log for each distinct setting in use, by the suffix
// its loggers carry. Requests that reach no host, and requests refused before
// that, use the default one.
type accessLogs struct {
	suffixes map[string]string
	logs     map[string]logConfig
}

func newAccessLogs() *accessLogs {
	l := &accessLogs{suffixes: map[string]string{settingKey(proxy.DefaultAccessLog()): ""}, logs: map[string]logConfig{}}
	l.logs["access"] = accessLog(proxy.DefaultAccessLog(), AccessLogger)
	return l
}

func accessLog(keep proxy.AccessLog, include ...string) logConfig {
	return logConfig{Writer: &logModule{Output: "stdout"}, Encoder: logEncoder(keep), Include: include}
}

func settingKey(log proxy.AccessLog) string {
	return fmt.Sprintf("%t %s", log.Query, strings.Join(slices.Sorted(slices.Values(log.Headers)), ","))
}

// logger returns the name a server's requests are logged under with setting,
// and makes that logger write with it.
func (l *accessLogs) logger(server string, setting *proxy.AccessLog) string {
	if setting == nil {
		return server
	}
	key := settingKey(*setting)
	suffix, known := l.suffixes[key]
	if !known {
		suffix = fmt.Sprintf("custom%d", len(l.suffixes))
		l.suffixes[key] = suffix
		l.logs["access-"+suffix] = accessLog(*setting)
	}
	if suffix == "" {
		return server
	}
	name := server + "." + suffix
	full := AccessLogger + "." + name
	log := l.logs["access-"+suffix]
	if slices.Contains(log.Include, full) {
		return name
	}
	log.Include = append(log.Include, full)
	l.logs["access-"+suffix] = log
	defaults := l.logs["access"]
	defaults.Exclude = append(defaults.Exclude, full)
	l.logs["access"] = defaults
	return name
}

// logAs makes the request be logged under name.
func logAs(name string) handler {
	return handler{Handler: "vars", AccessLoggerNames: []string{name}}
}
