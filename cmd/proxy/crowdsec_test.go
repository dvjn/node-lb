package main

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
)

func TestCrowdSecFlags(t *testing.T) {
	env := func(key string) func(string) string {
		return func(name string) string {
			if name == crowdSecAPIKeyEnv {
				return key
			}
			return ""
		}
	}
	files := map[string]string{
		"/secret/key":     "from-file\n",
		"/secret/crlf":    "from-file\r\n",
		"/secret/spaces":  "from-file  \n",
		"/secret/twolfs":  "from-file\n\n",
		"/secret/empty":   "\n",
		"/secret/leading": " from-file",
	}
	readFile := func(name string) ([]byte, error) {
		if content, ok := files[name]; ok {
			return []byte(content), nil
		}
		return nil, os.ErrNotExist
	}
	placeholder := "{env." + crowdSecLoadedKeyEnv + "}"
	for _, tc := range []struct {
		name    string
		flags   crowdSecFlags
		env     string
		want    *caddyconfig.CrowdSec
		wantKey string
		err     string
	}{
		{name: "off by default", want: nil},
		{name: "groups without a LAPI", flags: crowdSecFlags{groups: "public"}, err: "need -crowdsec-lapi-url"},
		{name: "key from the environment", env: "secret",
			flags:   crowdSecFlags{lapiURL: "http://crowdsec:8080", groups: "public, edge ,"},
			want:    &caddyconfig.CrowdSec{APIURL: "http://crowdsec:8080", APIKey: placeholder, Groups: []string{"public", "edge"}},
			wantKey: "secret"},
		{name: "key from a file wins", env: "secret",
			flags:   crowdSecFlags{lapiURL: "http://crowdsec:8080", appSecURL: "http://crowdsec:7422", groups: "public", apiKeyFile: "/secret/key"},
			want:    &caddyconfig.CrowdSec{APIURL: "http://crowdsec:8080", APIKey: placeholder, AppSecURL: "http://crowdsec:7422", Groups: []string{"public"}},
			wantKey: "from-file"},
		{name: "one trailing CRLF is dropped", flags: crowdSecFlags{lapiURL: "http://crowdsec:8080", groups: "public", apiKeyFile: "/secret/crlf"},
			want:    &caddyconfig.CrowdSec{APIURL: "http://crowdsec:8080", APIKey: placeholder, Groups: []string{"public"}},
			wantKey: "from-file"},
		{name: "trailing spaces", flags: crowdSecFlags{lapiURL: "http://crowdsec:8080", groups: "public", apiKeyFile: "/secret/spaces"}, err: "whitespace"},
		{name: "two trailing newlines", flags: crowdSecFlags{lapiURL: "http://crowdsec:8080", groups: "public", apiKeyFile: "/secret/twolfs"}, err: "whitespace"},
		{name: "leading space", flags: crowdSecFlags{lapiURL: "http://crowdsec:8080", groups: "public", apiKeyFile: "/secret/leading"}, err: "whitespace"},
		{name: "empty file", flags: crowdSecFlags{lapiURL: "http://crowdsec:8080", groups: "public", apiKeyFile: "/secret/empty"}, err: "no CrowdSec API key"},
		{name: "space-padded env", env: " secret", flags: crowdSecFlags{lapiURL: "http://crowdsec:8080", groups: "public"}, err: "whitespace"},
		{name: "no key", flags: crowdSecFlags{lapiURL: "http://crowdsec:8080", groups: "public"}, err: "no CrowdSec API key"},
		{name: "unreadable key file", env: "secret", flags: crowdSecFlags{lapiURL: "http://crowdsec:8080", groups: "public", apiKeyFile: "/missing"}, err: "reading"},
		{name: "no groups", env: "secret", flags: crowdSecFlags{lapiURL: "http://crowdsec:8080"}, err: "at least one group"},
		{name: "not a URL", env: "secret", flags: crowdSecFlags{lapiURL: "crowdsec:8080", groups: "public"}, err: "not an http or https URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, key, err := tc.flags.options(env(tc.env), readFile)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				if strings.Contains(err.Error(), "from-file") {
					t.Errorf("the error leaks the key: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) || key != tc.wantKey {
				t.Errorf("got %+v key %q, want %+v key %q", got, key, tc.want, tc.wantKey)
			}
		})
	}
}

// Invariant: the key itself never reaches the rendered config or the logs.
func TestCrowdSecKeyStaysOutOfTheConfig(t *testing.T) {
	for _, flags := range []crowdSecFlags{
		{lapiURL: "http://crowdsec:8080", groups: "public"},
		{lapiURL: "http://crowdsec:8080", groups: "public", apiKeyFile: "/run/key"},
	} {
		got, _, err := flags.options(func(string) string { return "the-key" },
			func(string) ([]byte, error) { return []byte("the-key"), nil })
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{got.APIKey, flags.keySource()} {
			if strings.Contains(field, "the-key") {
				t.Errorf("the key leaks into %q", field)
			}
		}
	}
}
