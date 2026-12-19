//go:build linux

package nfqueue

import (
	"strings"
	"testing"

	"github.com/sunbk201/ua3f/internal/server/base"
	"sigs.k8s.io/knftables"
)

func TestNftSetNfqueueSkipIPv6HTTPS(t *testing.T) {
	const wantRule = "meta nfproto ipv6 tcp dport 443 counter return"

	for _, tc := range []struct {
		env  string
		want bool
	}{
		{"", true},
		{"1", true},
		{"0", false},
		{"false", false},
	} {
		t.Run("env="+tc.env, func(t *testing.T) {
			t.Setenv("UA3F_SKIP_IPV6_HTTPS", tc.env)
			fake := knftables.NewFake(knftables.InetFamily, "UA3F")
			table := &knftables.Table{Name: "UA3F", Family: knftables.InetFamily}
			tx := fake.NewTransaction()
			tx.Add(table)

			s := &Server{
				nfqServer:     &base.NfqueueServer{QueueNum: 10201},
				NotHTTPCtMark: 0x201,
			}
			s.NftSetNfqueue(tx, table)

			if got := strings.Contains(tx.String(), wantRule); got != tc.want {
				t.Fatalf("env=%q: rule present=%v, want %v\ntx:\n%s", tc.env, got, tc.want, tx.String())
			}
		})
	}
}
