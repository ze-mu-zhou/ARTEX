package config

import (
	"strings"
	"testing"
)

func TestRedactEscapedAndMalformedPasswords(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"quoted apostrophe", `host=localhost password='pa\'ss' dbname=d`, `host=localhost password=**** dbname=d`},
		{"unquoted space", `host=localhost password=pa\ ss dbname=d`, `host=localhost password=**** dbname=d`},
		{"escaped backslash", `password='pa\\ss' host=localhost`, `password=**** host=localhost`},
		{"escaped quote", `password="pa\"ss" host=localhost`, `password=**** host=localhost`},
		{"unterminated quoted password", `password='pa ss dbname=d`, `password=****`},
		{"trailing escape", `password=pa\`, `password=****`},
		{"multiple passwords", `dbname=d password='one\'suffix' password=two\ suffix host=h`, "dbname=d " + strings.Repeat("password=**** ", 2) + "host=h"},
		{"opaque URL", `postgres:user:secret@host`, `postgres:[redacted]`},
		{"opaque URL query", `postgresql:user:secret@host?password=more`, `postgresql:[redacted]`},
		{"malformed url bad percent escape", `postgres://artex:p%ssSecret@db:5432/artex`, `postgres://[redacted]`},
		{"malformed postgresql url bad port", `postgresql://artex:TopSecret!@db:badport/artex`, `postgres://[redacted]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Redact(tc.in); got != tc.want {
				t.Fatalf("Redact(%q) = %q; want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRedactQueryPasswords(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		secrets     []string
	}{
		{"valid", "password=ValidSentinel&sslmode=require", []string{"ValidSentinel"}},
		{"duplicate", "password=FirstSentinel&pass%77ord=SecondSentinel", []string{"FirstSentinel", "SecondSentinel"}},
		{"malformed password", "password=MalformedSentinel%ZZ", []string{"MalformedSentinel"}},
		{"partially parsed query", "password=ParsedSentinel&bad=PartialSentinel%2", []string{"ParsedSentinel", "PartialSentinel"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact("postgres://db/test?" + tc.query)
			for _, secret := range tc.secrets {
				if strings.Contains(got, secret) {
					t.Fatalf("redacted DSN contains %q", secret)
				}
			}
		})
	}
}
