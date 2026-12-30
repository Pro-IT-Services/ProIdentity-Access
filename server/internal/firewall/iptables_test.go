package firewall

import (
	"reflect"
	"strings"
	"testing"
)

func TestParsePortSpecsConvertsHyphenRangesForIptables(t *testing.T) {
	got, err := parsePortSpecs("ports: 1-3387,3390-65535")
	if err != nil {
		t.Fatalf("parsePortSpecs returned error: %v", err)
	}
	want := []string{"1:3387", "3390:65535"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePortSpecs() = %#v, want %#v", got, want)
	}
}

func TestParsePortSpecsAcceptsSinglesAndColonRanges(t *testing.T) {
	got, err := parsePortSpecs(" 22, 80, 1000:2000 ")
	if err != nil {
		t.Fatalf("parsePortSpecs returned error: %v", err)
	}
	want := []string{"22", "80", "1000:2000"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePortSpecs() = %#v, want %#v", got, want)
	}
}

func TestParsePortSpecsRejectsInvalidPorts(t *testing.T) {
	cases := []string{
		"0",
		"65536",
		"3389-1",
		"abc",
		"1-2-3",
	}
	for _, tc := range cases {
		if _, err := parsePortSpecs(tc); err == nil {
			t.Fatalf("parsePortSpecs(%q) returned nil error", tc)
		}
	}
}

func TestParsePortSpecsRejectsEmptyList(t *testing.T) {
	_, err := parsePortSpecs(" , ")
	if err == nil {
		t.Fatal("parsePortSpecs returned nil error")
	}
	if !strings.Contains(err.Error(), "empty port list") {
		t.Fatalf("parsePortSpecs error = %q, want empty port list", err.Error())
	}
}

// The private port of remote management is TCP only, and a resource for the same port is the same rule.
func TestOneProtocol(t *testing.T) {
	have, err := clientRuleSpecs("wg0", "10.8.0.2", []Rule{{CIDR: "10.8.0.1/32", Ports: "7443", Proto: "tcp"}})
	want := ruleKey{"10.8.0.2/32", "10.8.0.1/32", "wg0", "tcp", "7443"}
	if _, ok := have[want]; err != nil || len(have) != 1 || !ok {
		t.Fatalf("%v %v", have, err)
	}
	both, err := clientRuleSpecs("wg0", "10.8.0.2", []Rule{{CIDR: "10.8.0.1/32", Ports: "7443"}, {CIDR: "10.8.0.1/32", Ports: "7443", Proto: "tcp"}})
	if err != nil || len(both) != 2 || !reflect.DeepEqual(both[want], have[want]) {
		t.Fatalf("%v %v", both, err)
	}
}

func TestIptablesCommandIncludesExactRule(t *testing.T) {
	got := iptablesCommand("-A", "filter", "WG-VPN",
		"-s", "192.168.212.10/32",
		"-d", "192.168.100.32/32",
		"-p", "tcp",
		"--dport", "53",
		"-j", "ACCEPT",
	)
	want := "iptables -t filter -A WG-VPN -s 192.168.212.10/32 -d 192.168.100.32/32 -p tcp --dport 53 -j ACCEPT"
	if got != want {
		t.Fatalf("iptablesCommand() = %q, want %q", got, want)
	}
}
