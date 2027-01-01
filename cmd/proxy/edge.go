package main

import (
	"errors"
	"fmt"
	"net/netip"
	"net/textproto"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

// edgeFlags are the flags that change how every Gateway is served.
type edgeFlags struct {
	trustedProxies   string
	streamCloseDelay time.Duration

	headers map[string]string
}

func (f *edgeFlags) addHeader(raw string) error {
	name, value, found := strings.Cut(raw, ":")
	name, value = textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name)), strings.TrimSpace(value)
	if !found || value == "" || !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) {
		return errors.New("want 'Name: value'")
	}
	if strings.ContainsAny(value, "{}") {
		return errors.New("{ and } are not allowed in the value")
	}
	if _, repeated := f.headers[name]; repeated {
		return fmt.Errorf("%s is set twice", name)
	}
	if f.headers == nil {
		f.headers = map[string]string{}
	}
	f.headers[name] = value
	return nil
}

func (f edgeFlags) options() (caddyconfig.Options, error) {
	opts := caddyconfig.Options{ResponseHeaders: f.headers, StreamCloseDelay: f.streamCloseDelay}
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
