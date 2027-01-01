package main

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

// edgeFlags are the flags that change how every Gateway is served.
type edgeFlags struct {
	trustedProxies string
}

func (f edgeFlags) options() (caddyconfig.Options, error) {
	var opts caddyconfig.Options
	for raw := range strings.SplitSeq(f.trustedProxies, ",") {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		if addr, addrErr := netip.ParseAddr(raw); addrErr == nil {
			prefix, err = netip.PrefixFrom(addr, addr.BitLen()), nil
		}
		if err != nil {
			return opts, fmt.Errorf("-trusted-proxies: %q is not an address or CIDR", raw)
		}
		opts.TrustedProxies = append(opts.TrustedProxies, prefix.String())
	}
	return opts, nil
}
