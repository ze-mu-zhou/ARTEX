package config

import (
	"net/url"
	"strings"
	"testing"
)

func FuzzRedact(f *testing.F) {
	for _, seed := range []string{"", "standard", "12#", "a/b?c", "%zz", "a@b", "a b'c\\d", "\xff"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		_ = Redact(text) // Arbitrary bytes need not form a DSN.
		const sentinel = "RedactPasswordSentinel"
		password := text + sentinel
		quoted := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(password)
		for _, dsn := range []string{
			"postgres://" + url.UserPassword("u", password).String() + "@db/test",
			"postgresql://db/test?password=" + url.QueryEscape(password),
			"postgresql://db/test?password=" + url.QueryEscape(password) + "%zz",
			"host=db password='" + quoted + "' dbname=test",
			"host=db password='" + quoted,           // missing closing quote
			"postgres://u:" + password + "@db/test", // unescaped userinfo
		} {
			if got := Redact(dsn); strings.Contains(got, sentinel) {
				t.Fatalf("redacting %q exposed the password sentinel in %q", dsn, got)
			}
		}
	})
}
