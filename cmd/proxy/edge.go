package main

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

// edgeFlags are the flags that change how every Gateway is served.
type edgeFlags struct {
	trustedProxies   string
	streamCloseDelay time.Duration
}

func (f edgeFlags) options() (caddyconfig.Options, error) {
	opts := caddyconfig.Options{StreamCloseDelay: f.streamCloseDelay}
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
	if f.streamCloseDelay < 0 {
		return opts, errors.New("-stream-close-delay is negative")
	}
	return opts, nil
}
