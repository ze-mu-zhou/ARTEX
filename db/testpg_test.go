package db

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestIsolatedDatabaseIgnoresProductionConfig(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "")
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"database":{"dsn":"postgres://db/production"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", path)
	for _, name := range []string{"", "production"} {
		t.Setenv("ARTEX_PG_DBNAME", name)
		if dsn, _, err := DSN(); err == nil || dsn != "" {
			t.Fatal("test mode returned a database without an explicit test DSN")
		}
	}
}

func TestIsolatedDatabaseURL(t *testing.T) {
	for _, dsn := range []string{"postgres://db/base", "postgres://db/production?dbname=base", "postgres://db/?database=base"} {
		got, err := isolatedDatabaseURL(dsn, "server")
		if err != nil || got != "postgres://db/base_server" {
			t.Fatalf("isolatedDatabaseURL(%q) = %q, %v", dsn, got, err)
		}
	}
	for _, dsn := range []string{"postgres://db", "postgres://db/base?dbname=prod%xx", "host=db dbname=production"} {
		if _, err := isolatedDatabaseURL(dsn, "server"); err == nil {
			t.Fatalf("accepted ambiguous test DSN %q", dsn)
		}
	}
}

type pgTestReport struct {
	*testing.T

	failed, skipped bool
}

func (r *pgTestReport) Fatalf(string, ...any) { r.failed = true }
func (r *pgTestReport) Skipf(string, ...any)  { r.skipped = true }

func TestConfiguredPGErrorFails(t *testing.T) {
	for _, dsn := range []string{"postgres://db/test", ""} {
		t.Setenv("ARTEX_PG_DSN", dsn)
		r := &pgTestReport{T: t}
		SkipPGUnavailable(r, errors.New("injected migration failure"))
		if r.failed != (dsn != "") || r.skipped != (dsn == "") {
			t.Fatalf("explicit DSN=%t: failed=%t skipped=%t", dsn != "", r.failed, r.skipped)
		}
	}
}
