package admin

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var (
	// The firewall's catch-all rules go by the "wg+" interface wildcard. A server on
	// another name would be filtered only once it's known to the firewall.
	ifaceRe = regexp.MustCompile(`^wg[A-Za-z0-9_.-]{0,13}$`)
	labelRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

func cleanText(label, value string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	if len(value) > max {
		return "", fmt.Errorf("%s is too long", label)
	}
	if hasControl(value) {
		return "", fmt.Errorf("%s contains invalid control characters", label)
	}
	return value, nil
}

func hasControl(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validateInterfaceName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if !ifaceRe.MatchString(value) {
		return "", fmt.Errorf("interface_name must start with \"wg\", be at most 15 chars, and contain only letters, numbers, dot, underscore, or dash")
	}
	return value, nil
}

func validatePort(label string, port int) (int, error) {
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("%s must be between 1 and 65535", label)
	}
	return port, nil
}

func validateHost(label, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	if len(value) > 253 || hasControl(value) || strings.ContainsAny(value, `/\,"' `) {
		return "", fmt.Errorf("%s is not a valid host name or IP address", label)
	}
	host := strings.Trim(value, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	labels := strings.Split(host, ".")
	for _, part := range labels {
		if !labelRe.MatchString(part) {
			return "", fmt.Errorf("%s is not a valid host name or IP address", label)
		}
	}
	return strings.ToLower(host), nil
}

func validateIPv4Addr(label, value string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("%s must be an IPv4 address", label)
	}
	return addr.String(), nil
}

func validateIPv4Prefix(label, value string, minBits, maxBits int) (string, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
	if err != nil || !prefix.Addr().Is4() {
		return "", fmt.Errorf("%s must be an IPv4 CIDR prefix", label)
	}
	bits := prefix.Bits()
	if bits < minBits || bits > maxBits {
		return "", fmt.Errorf("%s prefix must be between /%d and /%d", label, minBits, maxBits)
	}
	return prefix.Masked().String(), nil
}

func validateResourceAddress(kind string, ip string, mask *int) (string, *int, error) {
	switch kind {
	case "host":
		addr, err := validateIPv4Addr("ip_address", ip)
		return addr, nil, err
	case "network":
		if mask == nil {
			return "", nil, fmt.Errorf("mask is required for network resources")
		}
		cidr, err := validateIPv4Prefix("resource network", fmt.Sprintf("%s/%d", strings.TrimSpace(ip), *mask), 1, 32)
		if err != nil {
			return "", nil, err
		}
		prefix, _ := netip.ParsePrefix(cidr)
		bits := prefix.Bits()
		return prefix.Addr().String(), &bits, nil
	default:
		return "", nil, fmt.Errorf("type must be host or network")
	}
}

func validateDNSList(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if ip := net.ParseIP(strings.Trim(part, "[]")); ip != nil {
			out = append(out, ip.String())
			continue
		}
		host, err := validateHost("dns", part)
		if err != nil {
			return "", err
		}
		out = append(out, host)
	}
	return strings.Join(out, ","), nil
}

func validateWireGuardPublicKey(value string) (string, error) {
	value = strings.TrimSpace(value)
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("public_key must be a base64 WireGuard public key")
	}
	return value, nil
}

func validateSettingValue(key, value string) (string, error) {
	switch key {
	case "vpn_name":
		return cleanText("vpn_name", value, 80)
	case "session_timeout":
		return validateIntSetting(key, value, 10, 86400)
	case "keepalive_interval":
		return validateIntSetting(key, value, 5, 3600)
	case "webauthn_rp_id":
		return validateHost(key, value)
	case "webauthn_rp_name":
		return cleanText(key, value, 80)
	case "webauthn_origin":
		return validateOrigin(value)
	case "push_auth_enabled":
		return validateBoolSetting(key, value)
	case "allow_personal_import", "require_2fa":
		return validateBoolSetting(key, value)
	case "device_binding":
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "on", "off":
			return strings.ToLower(strings.TrimSpace(value)), nil
		}
		return "", fmt.Errorf("device_binding must be on or off")
	case "retention_traffic_days", "retention_denials_days", "retention_unclaimed_device_days":
		return validateRetentionDays(key, value, 7)
	case "retention_audit_days", "retention_connection_events_days":
		return validateRetentionDays(key, value, 30)
	case "notifications_enabled":
		return validateBoolSetting(key, value)
	case "notifications_admin_url":
		value = strings.TrimSpace(value)
		if value == "" {
			return "", nil
		}
		if u, err := url.Parse(value); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(value) > 500 {
			return "", fmt.Errorf("notifications_admin_url must be an https address")
		}
		return value, nil
	case "push_auth_api_key":
		if strings.TrimSpace(value) == "" || value == configuredSecretMarker {
			return "", nil
		}
		return cleanText(key, value, 512)
	default:
		return "", fmt.Errorf("unknown setting %q", key)
	}
}

func validateBoolSetting(key, value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes", "on":
		return "true", nil
	case "false", "0", "no", "off":
		return "false", nil
	default:
		return "", fmt.Errorf("%s must be true or false", key)
	}
}

// validateRetentionDays: empty is the default, 0 keeps forever, and anything else
// is at least min, so a mistake can't wipe nearly everything within the hour.
func validateRetentionDays(key, value string, min int) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "0" {
		return value, nil
	}
	return validateIntSetting(key, value, min, 36500)
}

func validateIntSetting(key, value string, min, max int) (string, error) {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < min || n > max {
		return "", fmt.Errorf("%s must be a number between %d and %d", key, min, max)
	}
	return strconv.Itoa(n), nil
}

func validateOrigin(value string) (string, error) {
	value = strings.TrimSpace(value)
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("webauthn_origin must be an origin URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("webauthn_origin must use http or https")
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("webauthn_origin must not include a path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("webauthn_origin must not include query or fragment")
	}
	return u.Scheme + "://" + u.Host, nil
}
