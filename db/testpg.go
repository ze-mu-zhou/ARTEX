package db

import (
	"errors"
	"os"
	"strings"
)

// skipper is the part of testing.TB used by the PostgreSQL test helpers below.
// A local interface keeps the production package from importing "testing":
// *testing.T, *testing.B and the test-only wrappers all satisfy it.
type skipper interface {
	Helper()
	Skip(args ...any)
	Skipf(format string, args ...any)
}

// SkipPGUnavailable skips optional local DB tests. With an explicit DSN,
// a connection or migration error is a test failure.
func SkipPGUnavailable(t skipper, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")) != "" {
		if reporter, ok := t.(interface {
			Fatalf(format string, args ...any)
		}); ok {
			reporter.Fatalf("configured postgres unavailable: %v", err)
			return
		}
		panic(err) // A skip-only wrapper must still fail the test.
	}
	t.Skipf("postgres unavailable (%v)", err)
}

func SkipNoPG(t skipper) {
	t.Helper()
	SkipPGUnavailable(t, errors.New("no PostgreSQL store"))
}
