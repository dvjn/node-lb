package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

func TestEdgeFlags(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flags   edgeFlags
		headers []string
		want    caddyconfig.Options
		err     string
	}{
		{name: "nothing by default"},
		{name: "all set",
			flags:   edgeFlags{trustedProxies: "192.0.2.1, 2001:db8::/64 ,", passthroughNames: `^a-\d+$`, passthroughUpstream: "devices.edge:8443"},
			headers: []string{"x-content-type-options: nosniff", "Strict-Transport-Security: max-age=1; preload"},
			want: caddyconfig.Options{
				TrustedProxies:  []string{"192.0.2.1/32", "2001:db8::/64"},
				ResponseHeaders: map[string]string{"X-Content-Type-Options": "nosniff", "Strict-Transport-Security": "max-age=1; preload"},
				TLSPassthrough:  &caddyconfig.TLSPassthrough{ServerNames: `^a-\d+$`, Upstream: "devices.edge:8443"},
			}},
		{name: "proxy that is no address", flags: edgeFlags{trustedProxies: "zinc"}, err: "-trusted-proxies"},
		{name: "names without an upstream", flags: edgeFlags{passthroughNames: "a"}, err: "need each other"},
		{name: "upstream without names", flags: edgeFlags{passthroughUpstream: "a:1"}, err: "need each other"},
		{name: "broken expression", flags: edgeFlags{passthroughNames: "(", passthroughUpstream: "a:1"}, err: "-tls-passthrough-names"},
		{name: "upstream without a port", flags: edgeFlags{passthroughNames: "a", passthroughUpstream: "a"}, err: "host:port"},
		{name: "header without a value", headers: []string{"X-A"}, err: "Name: value"},
		{name: "header name with a space", headers: []string{"X A: b"}, err: "Name: value"},
		{name: "header with a Caddy placeholder", headers: []string{"X-A: {env.SECRET}"}, err: "not allowed"},
		{name: "header set twice", headers: []string{"X-A: b", "x-a: c"}, err: "twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			for _, header := range tc.headers {
				if err == nil {
					err = tc.flags.addHeader(header)
				}
			}
			var got caddyconfig.Options
			if err == nil {
				got, err = tc.flags.options()
			}
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
