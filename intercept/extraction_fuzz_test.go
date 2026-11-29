package intercept

import (
	"net/netip"
	"net/url"
	"testing"
)

func FuzzArgvScope(f *testing.F) {
	for _, seed := range []string{"", "example.test", "'quoted text'", "; echo next", "\x00"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		// Parse arbitrary shell text and exercise the compound deny matcher.
		// An allow for one executable cannot authorize a two-statement script.
		_, _ = ArgvPrefix(text)
		_, _ = matchSingleArgvRule("deny", `["ls"]`, "Bash", bashInput(text))
		if _, matched := matchSingleArgvRule("allow", `["ls"]`, "Bash", bashInput("ls; echo "+text)); matched {
			t.Fatalf("ls allow rule matched compound command with suffix %q", text)
		}
	})
}

func FuzzTargetScope(f *testing.F) {
	for _, seed := range []string{"", "APP.example.", "http://[::1]:443", "192.0.2.0/24", "approved.example", "@/?#"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if target, ok := NormalizeTarget(text); ok {
			if target.Host == "" || target.Port < 0 || target.Port > 65535 {
				t.Fatalf("invalid target %+v for %q", target, text)
			}
			switch target.Kind {
			case TargetCIDR:
				p, err := netip.ParsePrefix(target.Host)
				if err != nil || p.Masked().String() != target.Host {
					t.Fatalf("noncanonical prefix %q", target.Host)
				}
			case TargetIP:
				ip, err := netip.ParseAddr(target.Host)
				if err != nil || ip.Unmap().WithZone("").String() != target.Host {
					t.Fatalf("noncanonical address %q", target.Host)
				}
			case TargetDomain:
			default:
				t.Fatalf("unexpected target kind %q", target.Kind)
			}
		}
		_ = ExtractTargets("Bash", bashInput(text))
		// Userinfo and path are attacker-controlled. Neither can move the
		// authority to an approved host, even if it names one literally.
		u := url.URL{Scheme: "https", User: url.User(text), Host: "outside.example", Path: "/" + text}
		input := map[string]string{"url": u.String()}
		wantTargets(t, u.String(), targetsOf("WebFetch", input), Target{TargetDomain, "outside.example", 443})
		assertNoScopeApproval(t, "WebFetch", input, "outside.example")
	})
}
