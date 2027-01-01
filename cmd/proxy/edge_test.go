package main

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

func TestEdgeFlags(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags edgeFlags
		want  caddyconfig.Options
		err   string
	}{
		{name: "nothing by default"},
		{name: "all set",
			flags: edgeFlags{trustedProxies: "192.0.2.1, 2001:db8::/64 ,", streamCloseDelay: time.Minute},
			want: caddyconfig.Options{
				TrustedProxies:   []string{"192.0.2.1/32", "2001:db8::/64"},
				StreamCloseDelay: time.Minute,
			}},
		{name: "proxy that is no address", flags: edgeFlags{trustedProxies: "zinc"}, err: "-trusted-proxies"},
		{name: "negative delay", flags: edgeFlags{streamCloseDelay: -1}, err: "-stream-close-delay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.flags.options()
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
