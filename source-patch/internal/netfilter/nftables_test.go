package netfilter

import "testing"

func TestNftRuleIgnoreIPv6HTTPS(t *testing.T) {
	const want = "meta nfproto ipv6 tcp dport 443 counter return"
	if NftRuleIgnoreIPv6HTTPS != want {
		t.Fatalf("NftRuleIgnoreIPv6HTTPS = %q, want %q", NftRuleIgnoreIPv6HTTPS, want)
	}
}

func TestSkipIPv6HTTPS(t *testing.T) {
	cases := []struct {
		name string
		val  string
		set  bool
		want bool
	}{
		{name: "unset defaults to enabled", set: false, want: true},
		{name: "empty defaults to enabled", set: true, val: "", want: true},
		{name: "1 enabled", set: true, val: "1", want: true},
		{name: "true enabled", set: true, val: "true", want: true},
		{name: "0 disabled", set: true, val: "0", want: false},
		{name: "0 with spaces disabled", set: true, val: " 0 ", want: false},
		{name: "false disabled", set: true, val: "false", want: false},
		{name: "FALSE disabled", set: true, val: "FALSE", want: false},
		{name: "no disabled", set: true, val: "no", want: false},
		{name: "off disabled", set: true, val: "off", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.set {
				t.Setenv("UA3F_SKIP_IPV6_HTTPS", tc.val)
			} else {
				t.Setenv("UA3F_SKIP_IPV6_HTTPS", "")
			}
			if got := SkipIPv6HTTPS(); got != tc.want {
				t.Fatalf("SkipIPv6HTTPS() = %v, want %v (env=%q)", got, tc.want, tc.val)
			}
		})
	}
}
