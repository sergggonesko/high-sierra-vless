package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const sampleLink = "vless://11111111-2222-4333-8444-555555555555@example.test:443?"

func TestTransportMapping(t *testing.T) {
	tests := []struct {
		name string
		link string
		want map[string]any
	}{
		{
			"WebSocket early data",
			sampleLink + "security=tls&type=ws&host=edge.example.test&path=%2Fws%3Ftoken%3Da%26ed%3D2048",
			map[string]any{
				"type": "ws", "path": "/ws?token=a", "max_early_data": uint64(2048),
				"early_data_header_name": "Sec-WebSocket-Protocol",
				"headers":                map[string]string{"Host": "edge.example.test"},
			},
		},
		{
			"gRPC service",
			sampleLink + "security=tls&type=grpc&serviceName=tunnel&mode=gun",
			map[string]any{"type": "grpc", "service_name": "tunnel"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseLink(test.link)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got["transport"], test.want) {
				t.Fatalf("transport = %#v, want %#v", got["transport"], test.want)
			}
		})
	}
}

func TestTLSRequirements(t *testing.T) {
	for _, query := range []string{
		"security=none",
		"security=tls&allowInsecure=1",
		"security=tls&security=none",
		"security=tls&type=xhttp",
		"security=tls&type=grpc&mode=multi",
		"security=reality&sni=example.test&pbk=invalid",
		"security=tls&sni=example.test%0A",
	} {
		if _, err := configFromLink(sampleLink + query); err == nil {
			t.Errorf("accepted %q", query)
		}
	}
}

func TestRealityConfig(t *testing.T) {
	key := strings.Repeat("A", 43)
	link := "vless://11111111-2222-4333-8444-555555555555@[2001:db8::1]:443?" +
		"security=reality&type=raw&flow=xtls-rprx-vision&sni=example.test&pbk=" + key + "&sid=0123"
	config, err := configFromLink(link)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Outbounds []struct {
			Server string
			Flow   string
			TLS    struct {
				Reality struct {
					PublicKey string `json:"public_key"`
					ShortID   string `json:"short_id"`
				}
				UTLS struct{ Fingerprint string }
			}
		}
		Route struct{ Final string }
	}
	if err := json.Unmarshal(config, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Outbounds) != 1 {
		t.Fatalf("expected one VLESS outbound, got %d", len(decoded.Outbounds))
	}
	outbound := decoded.Outbounds[0]
	if outbound.Server != "2001:db8::1" || outbound.Flow != "xtls-rprx-vision" ||
		outbound.TLS.Reality.PublicKey != key || outbound.TLS.Reality.ShortID != "0123" ||
		outbound.TLS.UTLS.Fingerprint != "chrome" || decoded.Route.Final != gatewayTag {
		t.Fatalf("unexpected REALITY configuration: %s", config)
	}
}
