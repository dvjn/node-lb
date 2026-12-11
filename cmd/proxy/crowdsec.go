package main

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

const (
	crowdSecAPIKeyEnv = "CROWDSEC_API_KEY"
	// crowdSecLoadedKeyEnv holds the key read at startup; Caddy resolves it
	// on every config load, so a later change to the key's source cannot
	// break a reload.
	crowdSecLoadedKeyEnv = "NODE_LB_PROXY_CROWDSEC_API_KEY"
)

type crowdSecFlags struct {
	lapiURL, appSecURL, groups, apiKeyFile string
}

// options reads the bouncer key once and returns it apart from the Caddy
// options, which name it only by the placeholder of crowdSecLoadedKeyEnv.
func (f crowdSecFlags) options(getenv func(string) string, readFile func(string) ([]byte, error)) (*caddyconfig.CrowdSec, string, error) {
	if f.lapiURL == "" {
		if f.appSecURL != "" || f.groups != "" || f.apiKeyFile != "" {
			return nil, "", errors.New("-crowdsec-appsec-url, -crowdsec-groups and -crowdsec-api-key-file need -crowdsec-lapi-url")
		}
		return nil, "", nil
	}
	for flag, raw := range map[string]string{"-crowdsec-lapi-url": f.lapiURL, "-crowdsec-appsec-url": f.appSecURL} {
		if raw == "" {
			continue
		}
		if u, err := url.Parse(raw); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, "", fmt.Errorf("%s %q is not an http or https URL", flag, raw)
		}
	}
	var groups []string
	for group := range strings.SplitSeq(f.groups, ",") {
		if group = strings.TrimSpace(group); group != "" {
			groups = append(groups, group)
		}
	}
	if len(groups) == 0 {
		return nil, "", errors.New("-crowdsec-lapi-url needs -crowdsec-groups to name at least one group")
	}

	key := getenv(crowdSecAPIKeyEnv)
	if f.apiKeyFile != "" {
		raw, err := readFile(f.apiKeyFile)
		if err != nil {
			return nil, "", fmt.Errorf("reading the CrowdSec API key: %w", err)
		}
		key = string(raw)
	}
	key = strings.TrimSuffix(strings.TrimSuffix(key, "\n"), "\r")
	switch {
	case key == "":
		return nil, "", fmt.Errorf("no CrowdSec API key: set $%s or -crowdsec-api-key-file", crowdSecAPIKeyEnv)
	case strings.TrimSpace(key) != key:
		return nil, "", fmt.Errorf("the CrowdSec API key from %s has leading or trailing whitespace", f.keySource())
	}
	return &caddyconfig.CrowdSec{APIURL: f.lapiURL, APIKey: "{env." + crowdSecLoadedKeyEnv + "}", AppSecURL: f.appSecURL, Groups: groups}, key, nil
}

func (f crowdSecFlags) keySource() string {
	if f.apiKeyFile != "" {
		return "file " + f.apiKeyFile
	}
	return "$" + crowdSecAPIKeyEnv
}
