package caddy

import "testing"

func TestMaskQuery(t *testing.T) {
	for in, want := range map[string]string{
		"/plain":      "/plain",
		"/a?":         "/a?",
		"/a?b&c=&d=1": "/a?b&c=&d=1",
		"/%2e/a%2Fb?q=1%27%20OR%201=1&keyword=kept&page=%zz": "/%2e/a%2Fb?q=1%27%20OR%201=1&keyword=kept&page=%zz",
		"/?statement=1&decode=1&zipcode=2&sessions=3":        "/?statement=1&decode=1&zipcode=2&sessions=3",
		"/?next=%2Fhome%3Fpage%3D2":                          "/?next=%2Fhome%3Fpage%3D2",
		"/?token=":                                           "/?token=",
		"/?token=a=b":                                        "/?token=REDACTED",
		"/?%74oken=s":                                        "/?%74oken=REDACTED",
		"/?%2574oken=s":                                      "/?%2574oken=REDACTED",
		"/?user%5Bpassword%5D=s&auth[key]=s":                 "/?user%5Bpassword%5D=REDACTED&auth[key]=REDACTED",
		"/?next=/cb?code=s":                                  "/?next=REDACTED",
		"/?next=https%3A%2F%2Fa%2Fcb%3Fx%3D1%26token%3Ds":    "/?next=REDACTED",
		"/?next=%252Fcb%253Faccess_token%253Ds":              "/?next=REDACTED",
		"/?next=%2Fcb%23id_token%3Ds":                        "/?next=REDACTED",
	} {
		if got := maskQuery(in); got != want {
			t.Errorf("maskQuery(%q) = %q, want %q", in, got, want)
		}
	}
	for _, name := range []string{"code", "state", "apikey", "api_key", "X-Amz-Signature", "X-Amz-Credential", "id_token_hint", "accessToken",
		"session", "session_id", "sessionid", "sessionId", "token_id", "auth_code", "authCode", "device_code", "user_code", "otp", "assertion",
		"client_assertion", "SAMLResponse", "client_secret", "ticket"} {
		if got := maskQuery("/?a=1&" + name + "=s&b=2"); got != "/?a=1&"+name+"=REDACTED&b=2" {
			t.Errorf("%s is logged: %s", name, got)
		}
	}
}
