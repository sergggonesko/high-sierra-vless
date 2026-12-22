package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const maxLinkLength = 8192
const gatewayTag = "vless"

var uuidPattern = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
var labelPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func parseLink(link string) (map[string]any, error) {
	link = strings.TrimSpace(link)
	if len(link) > maxLinkLength || strings.ContainsAny(link, "\r\n\x00") {
		return nil, errors.New("вставьте одну ссылку vless://")
	}
	uri, err := url.Parse(link)
	if err != nil || uri.Scheme != "vless" || uri.User == nil || uri.Opaque != "" ||
		(uri.Path != "" && uri.Path != "/") {
		return nil, errors.New("ожидается ссылка vless:// с UUID, адресом и портом")
	}
	id := uri.User.Username()
	if _, hasPassword := uri.User.Password(); hasPassword || !uuidPattern.MatchString(id) {
		return nil, errors.New("в ссылке указан некорректный UUID")
	}
	host := uri.Hostname()
	port, err := strconv.ParseUint(uri.Port(), 10, 16)
	if !validHost(host) || err != nil || port == 0 {
		return nil, errors.New("в ссылке указан некорректный адрес или порт сервера")
	}
	query, err := url.ParseQuery(uri.RawQuery)
	if err != nil {
		return nil, errors.New("параметры ссылки имеют неверный формат")
	}
	for key, values := range query {
		if len(values) != 1 || strings.IndexFunc(values[0], unicode.IsControl) >= 0 {
			return nil, errors.New("параметры ссылки повторяются или содержат управляющие символы")
		}
		switch key {
		case "type", "security", "encryption", "flow", "sni", "fp", "alpn", "pbk", "sid", "spx",
			"host", "path", "serviceName", "mode", "headerType", "packetEncoding", "allowInsecure",
			"allow_insecure", "remarks":
		default:
			return nil, errors.New("в ссылке есть неподдерживаемый параметр")
		}
	}
	if value := query.Get("encryption"); value != "" && value != "none" {
		return nil, errors.New("движок принимает VLESS с encryption=none")
	}
	for _, key := range []string{"allowInsecure", "allow_insecure"} {
		if value := query.Get(key); value != "" && value != "0" && value != "false" {
			return nil, errors.New("проверка сертификата TLS обязательна")
		}
	}

	tls, err := tlsOptions(query)
	if err != nil {
		return nil, err
	}
	transport, err := transportOptions(query)
	if err != nil {
		return nil, err
	}
	outbound := map[string]any{
		"type": "vless", "tag": gatewayTag, "server": host,
		"server_port": port, "uuid": strings.ToLower(id), "tls": tls,
	}
	if transport != nil {
		outbound["transport"] = transport
	}
	if flow := query.Get("flow"); flow != "" {
		if flow != "xtls-rprx-vision" || transport != nil {
			return nil, errors.New("поддерживается только XTLS Vision поверх TCP")
		}
		outbound["flow"] = flow
	}
	if packetEncoding := query.Get("packetEncoding"); packetEncoding != "" {
		if packetEncoding != "xudp" && packetEncoding != "packetaddr" {
			return nil, errors.New("неподдерживаемая упаковка UDP")
		}
		outbound["packet_encoding"] = packetEncoding
	}
	return outbound, nil
}

func tlsOptions(query url.Values) (map[string]any, error) {
	security := query.Get("security")
	if security != "tls" && security != "reality" {
		return nil, errors.New("в ссылке требуется security=tls или security=reality")
	}
	tls := map[string]any{"enabled": true}
	if sni := query.Get("sni"); sni != "" {
		if !validHost(sni) {
			return nil, errors.New("в ссылке указан некорректный SNI")
		}
		tls["server_name"] = sni
	}
	if alpn := query.Get("alpn"); alpn != "" {
		protocols := strings.Split(alpn, ",")
		for _, protocol := range protocols {
			if len(protocol) == 0 || len(protocol) > 255 || strings.IndexFunc(protocol, unicode.IsSpace) >= 0 {
				return nil, errors.New("в ссылке указан некорректный ALPN")
			}
		}
		tls["alpn"] = protocols
	}
	fingerprint := query.Get("fp")
	if security == "reality" {
		if query.Get("sni") == "" {
			return nil, errors.New("в ссылке REALITY отсутствует SNI")
		}
		key := query.Get("pbk")
		keyBytes, err := base64.RawURLEncoding.DecodeString(key)
		if err != nil || len(keyBytes) != 32 {
			return nil, errors.New("в ссылке REALITY указан некорректный публичный ключ")
		}
		shortID := query.Get("sid")
		if _, err := hex.DecodeString(shortID); err != nil || len(shortID) > 16 {
			return nil, errors.New("в ссылке REALITY указан некорректный short ID")
		}
		tls["reality"] = map[string]any{"enabled": true, "public_key": key, "short_id": shortID}
		if fingerprint == "" {
			fingerprint = "chrome"
		}
	} else if query.Has("pbk") || query.Has("sid") || query.Has("spx") {
		return nil, errors.New("параметры REALITY требуют security=reality")
	}
	if fingerprint != "" && fingerprint != "none" {
		switch fingerprint {
		case "chrome", "firefox", "edge", "safari", "ios", "android", "360", "qq", "random", "randomized":
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
		default:
			return nil, errors.New("в ссылке указан неподдерживаемый TLS fingerprint")
		}
	} else if security == "reality" {
		return nil, errors.New("для REALITY требуется TLS fingerprint")
	}
	return tls, nil
}

func transportOptions(query url.Values) (map[string]any, error) {
	kind := query.Get("type")
	if header := query.Get("headerType"); header != "" && header != "none" {
		return nil, errors.New("в ссылке указан неподдерживаемый headerType")
	}
	if kind != "grpc" && (query.Get("serviceName") != "" || query.Get("mode") != "") {
		return nil, errors.New("serviceName и mode требуют type=grpc")
	}
	path, host := query.Get("path"), query.Get("host")
	switch kind {
	case "", "tcp", "raw":
		if path != "" && path != "/" || host != "" {
			return nil, errors.New("для TCP укажите имя сервера в параметре sni")
		}
		return nil, nil
	case "ws", "httpupgrade":
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") {
			return nil, errors.New("путь транспорта должен начинаться с /")
		}
		transport := map[string]any{"type": kind, "path": path}
		if host != "" {
			location, err := url.Parse("//" + host)
			if err != nil || !validHost(location.Hostname()) || location.Host != host || location.User != nil {
				return nil, errors.New("в ссылке указан некорректный Host транспорта")
			}
			if kind == "ws" {
				transport["headers"] = map[string]string{"Host": host}
			} else {
				transport["host"] = host
			}
		}
		if kind == "ws" {
			wsPath, err := url.ParseRequestURI(path)
			if err != nil || strings.Contains(path, "#") {
				return nil, errors.New("в ссылке указан некорректный путь WebSocket")
			}
			wsQuery, err := url.ParseQuery(wsPath.RawQuery)
			if err != nil {
				return nil, errors.New("параметры пути WebSocket имеют неверный формат")
			}
			if values, ok := wsQuery["ed"]; ok {
				earlyData, err := strconv.ParseUint(values[0], 10, 32)
				if len(values) != 1 || err != nil {
					return nil, errors.New("в ссылке указан некорректный параметр ed")
				}
				wsQuery.Del("ed")
				wsPath.RawQuery = wsQuery.Encode()
				wsPath.ForceQuery = false
				transport["path"] = wsPath.RequestURI()
				transport["max_early_data"] = earlyData
				transport["early_data_header_name"] = "Sec-WebSocket-Protocol"
			}
		}
		return transport, nil
	case "grpc":
		if mode := query.Get("mode"); mode != "" && mode != "gun" {
			return nil, errors.New("поддерживается только gRPC в режиме gun")
		}
		if path != "" || host != "" {
			return nil, errors.New("для gRPC используйте serviceName и sni")
		}
		return map[string]any{"type": "grpc", "service_name": query.Get("serviceName")}, nil
	default:
		return nil, errors.New("поддерживаются транспорты TCP, WebSocket, gRPC и HTTPUpgrade")
	}
}

func tunnelConfig(outbound map[string]any) ([]byte, error) {
	dnsServer := func(tag string) map[string]any {
		return map[string]any{
			"type": "https", "tag": tag, "server": "1.1.1.1",
			"tls": map[string]any{"enabled": true, "server_name": "cloudflare-dns.com"},
		}
	}
	bootstrap, dns := dnsServer("bootstrap"), dnsServer("tunnel-dns")
	dns["detour"] = gatewayTag
	config := map[string]any{
		"log": map[string]any{"level": "info"},
		"dns": map[string]any{
			"servers": []any{bootstrap, dns},
			"final":   "tunnel-dns",
		},
		"inbounds": []any{map[string]any{
			"type": "tun", "tag": "tun", "mtu": 1500, "auto_route": true,
			"address":  []string{"172.31.246.1/30", "fdad:793e:6f27::1/126"},
			"dns_mode": "hijack",
		}},
		"outbounds": []any{outbound},
		"route": map[string]any{
			"auto_detect_interface": true, "default_domain_resolver": "bootstrap", "final": gatewayTag,
			"rules": []any{map[string]any{"port": 53, "action": "hijack-dns"}},
		},
	}
	payload, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("не удалось собрать конфигурацию: %w", err)
	}
	return payload, nil
}
