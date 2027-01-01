package main

import (
	"reflect"
	"strings"
	"testing"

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
		{name: "address and range",
			flags: edgeFlags{trustedProxies: "192.0.2.1, 2001:db8::/64 ,"},
			want: caddyconfig.Options{
				TrustedProxies: []string{"192.0.2.1/32", "2001:db8::/64"},
			}},
		{name: "proxy that is no address", flags: edgeFlags{trustedProxies: "zinc"}, err: "-trusted-proxies"},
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
