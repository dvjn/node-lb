package caddy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// TestGoldenConfigsPassCaddyValidation provisions every golden config with
// the modules this package imports, so a key or module Caddy rejects fails
// here and not in a pod.
func TestGoldenConfigsPassCaddyValidation(t *testing.T) {
	if testing.Short() {
		t.Skip("provisions the embedded Caddy")
	}
	paths, err := filepath.Glob(filepath.Join("..", "caddyconfig", "testdata", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no golden configs found: %v", err)
	}
	cert, key := certificate(t, "golden.example", 1)
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			// Goldens hold placeholder PEM text; Caddy parses certificates when provisioning.
			if apps, ok := doc["apps"].(map[string]any); ok {
				if tlsApp, ok := apps["tls"].(map[string]any); ok {
					if certs, ok := tlsApp["certificates"].(map[string]any); ok {
						for _, entry := range certs["load_pem"].([]any) {
							pair := entry.(map[string]any)
							pair["certificate"], pair["key"] = string(cert), string(key)
						}
					}
				}
			}
			// Goldens name the bouncer key by placeholder; Caddy refuses an empty key.
			if apps, ok := doc["apps"].(map[string]any); ok {
				if crowdsec, ok := apps["crowdsec"].(map[string]any); ok {
					crowdsec["api_key"] = "golden-key"
				}
			}
			doc["storage"].(map[string]any)["root"] = t.TempDir()
			raw, err = json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			var cfg caddy.Config
			if err := caddy.StrictUnmarshalJSON(raw, &cfg); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if err := caddy.Validate(&cfg); err != nil {
				t.Errorf("Caddy rejects %s: %v", filepath.Base(path), err)
			}
		})
	}
}
