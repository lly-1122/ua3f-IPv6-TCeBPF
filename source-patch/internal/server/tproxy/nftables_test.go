//go:build linux

package tproxy

import (
	"strings"
	"testing"

	"github.com/sunbk201/ua3f/internal/config"
	"github.com/sunbk201/ua3f/internal/server/base"
	"sigs.k8s.io/knftables"
)

func TestNftSetTproxySkipIPv6HTTPS(t *testing.T) {
	const wantRule = "meta nfproto ipv6 tcp dport 443 counter return"

	for _, tc := range []struct {
		env  string
		want int
	}{
		{"", 2},      // PREROUTING + OUTPUT
		{"1", 2},     // PREROUTING + OUTPUT
		{"0", 0},     // disabled
		{"false", 0}, // disabled
	} {
		t.Run("env="+tc.env, func(t *testing.T) {
			t.Setenv("UA3F_SKIP_IPV6_HTTPS", tc.env)
			fake := knftables.NewFake(knftables.InetFamily, "UA3F")
			table := &knftables.Table{Name: "UA3F", Family: knftables.InetFamily}
			tx := fake.NewTransaction()
			tx.Add(table)

			s := &Server{
				Server:           base.Server{Cfg: &config.Config{Port: 1080}},
				tproxyFwMark:     "0x1c9",
				tproxyRouteTable: "0x1c9",
				so_mark:          base.SO_MARK,
			}
			s.NftSetTproxy(tx, table)

			if got := strings.Count(tx.String(), wantRule); got != tc.want {
				t.Fatalf("env=%q: rule count=%d, want %d\ntx:\n%s", tc.env, got, tc.want, tx.String())
			}
		})
	}
}
