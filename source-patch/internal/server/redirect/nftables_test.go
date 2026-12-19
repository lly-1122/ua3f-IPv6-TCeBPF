//go:build linux

package redirect

import (
	"strings"
	"testing"

	"github.com/sunbk201/ua3f/internal/config"
	"github.com/sunbk201/ua3f/internal/netfilter"
	"github.com/sunbk201/ua3f/internal/server/base"
	"sigs.k8s.io/knftables"
)

func TestNftSetRedirectSkipIPv6HTTPS(t *testing.T) {
	const wantRule = "meta nfproto ipv6 tcp dport 443 counter return"

	runCase := func(t *testing.T, envVal string, expectPresent bool) {
		t.Helper()
		t.Setenv("UA3F_SKIP_IPV6_HTTPS", envVal)

		fake := knftables.NewFake(knftables.InetFamily, "UA3F")
		table := &knftables.Table{
			Name:   "UA3F",
			Family: knftables.InetFamily,
		}
		tx := fake.NewTransaction()
		tx.Add(table)

		s := &Server{
			Server: base.Server{
				Cfg: &config.Config{Port: 1080},
			},
			so_mark: base.SO_MARK,
		}
		s.NftSetRedirect(tx, table)

		dump := tx.String()
		gotPresent := strings.Contains(dump, wantRule)
		if gotPresent != expectPresent {
			t.Fatalf("env=%q: rule %q present=%v, want %v\ntx:\n%s",
				envVal, wantRule, gotPresent, expectPresent, dump)
		}
		if expectPresent {
			// Verify bypass rule appears before redirect rule.
			idxBypass := strings.Index(dump, wantRule)
			idxRedirect := strings.Index(dump, "redirect to :1080")
			if idxBypass < 0 || idxRedirect < 0 || idxBypass >= idxRedirect {
				t.Fatalf("bypass rule (idx=%d) must precede redirect rule (idx=%d)\ntx:\n%s",
					idxBypass, idxRedirect, dump)
			}
			// Verify IPv4 is not affected by the IPv6 rule text.
			if !strings.Contains(dump, netfilter.NftRuleIgnorePorts) {
				t.Fatalf("expected NftRuleIgnorePorts in tx")
			}
		}
	}

	t.Run("default enabled", func(t *testing.T) { runCase(t, "", true) })
	t.Run("explicit enabled", func(t *testing.T) { runCase(t, "1", true) })
	t.Run("disabled with 0", func(t *testing.T) { runCase(t, "0", false) })
	t.Run("disabled with false", func(t *testing.T) { runCase(t, "false", false) })
}
