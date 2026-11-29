// Package db is the PostgreSQL data source for ARTEX (replacing the old graph
// single-file SQLite). It opens the connection, applies the schema, and seeds
// the built-in agents and variable catalog.
//
// Schema changes:
//   - schema.sql remains the idempotent base, executed on every startup.
//   - Any new DDL goes in a numbered migration, migrations/NNNN_slug.sql.
//     Open applies pending migrations once, in version order, and records
//     each in schema_migrations with the SHA-256 of its file.
//   - A published migration is never edited: Open refuses to start when an
//     applied migration's checksum no longer matches its file. Fix forward
//     with a new migration instead.
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")

	"github.com/Autumn-27/artex/config"
)

//go:embed schema.sql
var schemaSQL string

const schemaMigrationLockKey int64 = 7337741001

// maxOpenConns is the connection pool cap; see the note in Open. It sits well
// below PostgreSQL's default max_connections=100, yet well above the
// application's own nested checkout depth (the startup schema advisory lock
// lets seedBuiltins check out another connection while holding one), so it
// never deadlocks itself.
const maxOpenConns = 32

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

type rowScanner interface {
	Scan(dest ...any) error
}

type schemaExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session-level lock to one checked-out
// connection. Running pg_advisory_lock through *sql.DB is incorrect because a
// later schema or unlock call may use a different pooled PostgreSQL session.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer closeResource(conn, "database connection")
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	// Release the session lock even when the caller canceled the migration.
	defer func() {
		if _, unlockErr := conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration makes long, multi-table archive transactions
// mutually exclusive with startup DDL while allowing ordinary runtime queries
// to continue normally.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if _, err := tx.ExecContext(context.Background(), `SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string and reports where it came from.
// Precedence: env ARTEX_PG_DSN > ARTEX_PG_HOST/USER/PASSWORD/DBNAME > config
// file (config.json). There is no built-in default — it errors if no source
// is configured.
func DSN() (dsn, source string, err error) {
	if isolatedTestMode {
		dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
		if dsn == "" {
			return "", "", errors.New("set ARTEX_PG_DSN to run PostgreSQL tests")
		}
		return dsn, "environment variable ARTEX_PG_DSN", nil
	}
	return config.PostgresDSN()
}

// Set by package TestMain before it starts any tests.
var isolatedTestMode bool

// SuffixTestDatabase selects a per-package database for PostgreSQL tests.
// An absent explicit DSN disables DB tests, including config-file fallback.
func SuffixTestDatabase(suffix string) {
	isolatedTestMode = true
	v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if v == "" {
		return
	}
	dsn, err := isolatedDatabaseURL(v, suffix)
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("ARTEX_PG_DSN", dsn); err != nil {
		panic("could not configure isolated test database")
	}
}

func isolatedDatabaseURL(dsn, suffix string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Opaque != "" {
		return "", errors.New("ARTEX_PG_DSN for tests must be a PostgreSQL URL")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", errors.New("invalid ARTEX_PG_DSN query for tests")
	}
	// pgx lets query parameters override the URL path. Canonicalize the
	// database into the path so maintenance connections can replace it too.
	name := strings.TrimLeft(u.Path, "/")
	for _, key := range []string{"database", "dbname"} {
		if q.Has(key) {
			name = q.Get(key)
			q.Del(key)
		}
	}
	if name == "" || suffix == "" || len(name+"_"+suffix) > 63 {
		return "", errors.New("test database requires a name and suffix fitting the PostgreSQL identifier limit")
	}
	u.Path = "/" + name + "_" + suffix
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// DB wraps the shared *sql.DB. PG handles its own connection pool + concurrency
// (MVCC), so unlike the old SQLite store there is no process-wide write mutex.
type DB struct{ *sql.DB }

// ensureDatabase connects to the postgres system database and creates the target
// database if it does not exist. dsn must be a postgres:// URL.
func ensureDatabase(ctx context.Context, dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil // unparseable DSN — let the normal Open fail with a clear error
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	// connect to the postgres maintenance database instead
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil // best-effort; let Open surface the real error
	}
	defer closeResource(admin, "administrative database")
	if err := admin.PingContext(ctx); err != nil {
		return nil
	}
	var exists bool
	if err := admin.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)`, dbName).Scan(&exists); err != nil {
		return fmt.Errorf("check database existence: %w", err)
	}
	if !exists {
		if _, err := admin.ExecContext(ctx, createDatabaseSQL(dbName)); err != nil {
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

// createDatabaseSQL builds the CREATE DATABASE statement for a DSN-supplied
// database name. pgx.Identifier quotes it and doubles any embedded quote, so
// the name cannot close the identifier, and names PostgreSQL accepts but a
// restrictive allowlist would reject (hyphens, dots, non-ASCII) keep working.
func createDatabaseSQL(name string) string {
	return "CREATE DATABASE " + pgx.Identifier{name}.Sanitize()
}

// Open connects, applies the schema (idempotent) and the embedded versioned
// migrations, and seeds builtin rows.
func Open(dsn string) (*DB, error) {
	return openWithMigrations(dsn, migrationsFS())
}

// openWithMigrations is Open with the migration set as a parameter, so tests
// can pass an fstest.MapFS.
func openWithMigrations(dsn string, migrations fs.FS) (*DB, error) {
	ctx := context.Background()
	if err := ensureDatabase(ctx, dsn); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	// database/sql does not limit connections by default: when the pool has no
	// idle connection it unconditionally opens a new one, all the way up to
	// PostgreSQL's max_connections (default 100) before being refused — so
	// peak-load queries get an **error** like `FATAL: sorry, too many clients
	// already`. With a cap, excess queries instead queue waiting for an idle
	// connection — under the same load they become slower rather than failing,
	// and callers no longer have to distinguish "cannot read" from "not there".
	// maxOpenConns must leave headroom for psql / reset-password.sh and any
	// coexisting instances; if max_connections is lowered, lower this too.
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.PingContext(ctx); err != nil {
		closeResource(sqlDB, "database")
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), err)
	}
	d := &DB{sqlDB}
	// pgx runs multi-statement Exec via the simple protocol when there are no args.
	// Keep the dedicated lock connection checked out until both DDL and seeding
	// finish so concurrent application instances cannot initialize out of order.
	err = withSchemaMigrationLock(ctx, sqlDB, func(conn *sql.Conn) error {
		if err := applySchemaWithRetry(ctx, conn, time.Sleep); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
		// Runs on conn, the lock holder; it must not call EnsureLLM*Table,
		// whose own lock request would wait on conn forever.
		if err := applyMigrations(ctx, conn, migrations); err != nil {
			return fmt.Errorf("apply migrations: %w", err)
		}
		if err := d.seedBuiltins(ctx); err != nil {
			return fmt.Errorf("seed builtins: %w", err)
		}
		return nil
	})
	if err != nil {
		closeResource(sqlDB, "database")
		return nil, err
	}
	return d, nil
}

// builtinAgent describes one of the fixed agents and its prompt-variable catalog.
type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool // default interactive-shell switch at row creation; ON CONFLICT does not override a user's later manual toggle
	runSeconds            *int // per-run wall-clock limit (seconds) at row creation; nil = use the seed default (1200), 0 = unlimited
}

type promptVar struct{ name, desc, example, source string }

// builtinAgents mirrors docs §5(a). Built-in tools are not stored in the DB;
// only agents + the variable catalog are seeded here.
// Note: the interactive-shell default for planner/worker/mainagent/auto is set
// to true uniformly by the interactive_shell_default_v1 block below (respecting
// later toggles); interactiveShell here is only for new agents that need
// "on by default at row creation".
var builtinAgents = []builtinAgent{
	{"goals", "Goal Decomposer", "goals", "Breaks a penetration testing task's goal into several independent, verifiable sub-goals.", []promptVar{
		{"EngagementDescription", "Task description (test target/background)", "Test the example.com site", "exploration"},
		// Now is a global runtime variable (see server.globalPromptVars) and is no
		// longer defined in each agent's catalog, otherwise withGlobalVars would
		// collide with the global entry when appending.
	}, false, nil},
	{"planner", "Planner", "planner", "Reads the posture, judges goals, and only adds exploration intents when there is a genuinely uncovered new direction (one planning loop per task).", []promptVar{
		{"Goal", "Overall task goal", "Gain admin access to example.com", "exploration"},
		{"AssetSummary", "Asset count/type distribution summary (optional)", "domain:3 ip:5 site:2", "distilled"},
	}, false, nil},
	{"mainagent", "Main", "main", "Human-machine interface: observes progress and turns human intent into hints or high-priority intents.", []promptVar{
		{"Goal", "Current task goal", "Gain admin access to example.com", "exploration"},
		{"AssetSummary", "Initial posture summary (optional)", "domain:3 ip:5", "distilled"},
		{"FindingsSummary", "Confirmed vulnerability summary (optional)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "Worker", "worker", "Picks up one intent and executes it, writes discovered facts/vulnerabilities back to the knowledge graph, then stops.", []promptVar{
		{"ProxyAddr", "Recorded proxy address (drives the if/else dual wording)", "127.0.0.1:8080", "runtime"},
		{"WorkerName", "Worker self-identifier (optional)", "worker-1", "runtime"},
	}, false, nil},
	// Auto: built-in "platform operations" agent. Does not join the pentest
	// orchestration loop; driven from the chat page, operates the platform with tools.
	{"auto", "Auto", "assistant", "Platform operations assistant: manages tasks (create/view/pause/hint) and assets with tools, and can create/modify skills, custom tools, and MCP.", nil, false, nil},
	// Pentest: built-in "solo pentest" agent. Driven from the chat page, it walks the
	// full pentest chain alone from recon to wrap-up, planning, executing and
	// verifying by itself. Interactive shell is on by default.
	{"pentest", "Penetration Testing", "assistant", "Solo pentest agent: single-handedly walks the full chain from recon → attack surface → deep exploitation → verification → wrap-up, with its own planning, execution, and adversarial verification.", nil, true, new(0)},
}

// seedBuiltins inserts the fixed built-in agents and their variable catalog (idempotent).
func (d *DB) seedBuiltins(ctx context.Context) error {
	for _, a := range builtinAgents {
		var agentID int64
		err := d.QueryRowContext(ctx, `
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, err := d.ExecContext(ctx, `
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	// Drop catalog entries for variables that were renamed, so the white-list no
	// longer advertises a name templates can't resolve (EngagementTitle→Description).
	// After 'Now' was promoted from each agent's catalog to a global runtime
	// variable, old DBs still carry a leftover 'Now' entry for goals, which would
	// collide with the global one (duplicate key in the frontend variable list);
	// clean it up here too.
	if _, err := d.ExecContext(ctx, `DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	// Default-on interactive_shell for the execution agents (planner/worker)
	// ONCE — respects a later user toggle-off (guarded by a settings flag). goals(one-shot
	// decomposer) and pure orchestrators (mainagent/auto) stay off. Runs after the column
	// exists (schema applied before seed).
	v, _, err := d.getSetting(ctx, "interactive_shell_default_v1")
	if err != nil {
		return err
	}
	if v != "true" {
		if _, err := d.ExecContext(ctx, `UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker')`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		if err := d.setSetting(ctx, "interactive_shell_default_v1", "true"); err != nil {
			return err
		}
	}
	// Seed the built-in browser (Playwright) MCP once — DISABLED by default (the
	// user enables it when needed), no proxy by default. The traffic-capture
	// toggle injects/strips
	// the recording proxy + CA at runtime (server.Manager.syncBrowserMCPProxy).
	// Insert only if absent so we never clobber user edits (args/env/enabled/
	// visibility) on restart.
	// Launched through the installed playwright-mcp binary, not `npx
	// @playwright/mcp`: npx asks the npm registry on every start, even with the
	// package installed globally, so the version that runs is the registry's.
	// --browser chromium: the default is the "chrome" channel (Google Chrome),
	// which the image does not have; it ships Playwright's Chromium.
	if _, err := d.ExecContext(ctx, `
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('browser', 'stdio', $1, $2, '{}', false)
ON CONFLICT (name) DO NOTHING`,
		browserMCPCommand, browserMCPSeedArgs); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	if err := d.migrateStockBrowserMCP(ctx); err != nil {
		return fmt.Errorf("migrate browser mcp: %w", err)
	}
	// NOTE: the placeholder ScopeSentry data-source MCP (empty URL + empty X-API-Key,
	// disabled) is seeded directly in schema.sql §F so a raw `psql < schema.sql` init
	// also gets it. schema.sql is Exec'd on every startup, so it stays idempotent.
	if err := d.seedBuiltinSkillVisibility(ctx); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	return d.seedSafetyRules(ctx)
}

func (d *DB) seedSafetyRules(ctx context.Context) error {
	if err := d.seedDefaultInterceptRules(ctx); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.seedPersistenceApprovalRules(ctx); err != nil {
		return fmt.Errorf("seed persistence approval rules: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV2(ctx); err != nil {
		return fmt.Errorf("seed intercept rules v2: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV3(ctx); err != nil {
		return fmt.Errorf("seed intercept rules v3: %w", err)
	}
	if err := d.seedDefaultAssetInterceptRules(ctx); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	if err := d.seedTargetGateExemptions(ctx); err != nil {
		return fmt.Errorf("seed target-gate exemptions: %w", err)
	}
	return nil
}

// seedDefaultAssetInterceptRules inserts the built-in asset blocklist (fuzzy
// domain matches for government / education sites) once on first startup. Gated
// by a settings flag so a user's later disable/delete is never resurrected on
// restart — same policy as the intercept-rule seed.
func (d *DB) seedDefaultAssetInterceptRules(ctx context.Context) error {
	v, _, err := d.getSetting(ctx, "asset_intercept_default_rules_v1")
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	rules := []struct {
		kind    string
		pattern string
		note    string
	}{
		{"fuzzy_domain", ".gov", "[built-in] Government websites (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[built-in] Government websites (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[built-in] Education websites (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[built-in] Education websites (.edu.cn)"},
	}
	for _, r := range rules {
		if _, err := d.ExecContext(ctx, `
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.setSetting(ctx, "asset_intercept_default_rules_v1", "done")
}

// builtinSkillVisibility maps a shipped skill's directory name → the built-in
// agent keys that should see it by default. The skill FILES themselves live on the
// filesystem (SkillDir, loaded by norma at runtime); DB only carries this visibility
// binding. Skills omitted here (e.g. playwright-cli, scopesentry) ship invisible by
// default — the user turns them on per-agent when needed. scopesentry additionally
// declares `mcps: ScopeSentry`, which only takes effect once it's made visible and
// that MCP is enabled/configured.
var builtinSkillVisibility = map[string][]string{
	"api-recon": {"pentest", "worker"},
}

// seedBuiltinSkillVisibility binds the shipped built-in skills to their default
// agents. Insert-if-absent (ON CONFLICT DO NOTHING) so a user's later toggle-off is
// never resurrected on restart — matches the browser-MCP / intercept-rule seed policy.
//
// This only holds while toggle-off keeps the row: ToggleSkillVisibility and
// SetAgentSkillVisibility write enabled=false rather than DELETE, so "explicitly
// off" is distinguishable from "never seeded". Deleting a skill is the one path
// that removes rows (DeleteSkillVisibility), which is what lets a re-installed
// skill be seeded again.
func (d *DB) seedBuiltinSkillVisibility(ctx context.Context) error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if _, err := d.ExecContext(ctx, `
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

// seedDefaultInterceptRules inserts built-in safety intercept rules once on
// first startup. The seed is gated by a settings flag so user edits (disable,
// delete, re-order) are never overwritten on subsequent restarts.
func (d *DB) seedDefaultInterceptRules(ctx context.Context) error {
	v, _, err := d.getSetting(ctx, "intercept_default_rules_v1")
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	for _, r := range defaultInterceptRules {
		if _, err := d.ExecContext(ctx, `
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.setSetting(ctx, "intercept_default_rules_v1", "done")
}

type interceptSeedRule struct {
	name     string
	target   string // tool_name | tool_input
	typ      string // string | regex
	pattern  string
	action   string
	message  string
	priority int
}

var defaultInterceptRules = []interceptSeedRule{
	// ── System-destructive commands (priority 100) ───────────────────────
	{
		name:     "[built-in] Recursive force delete rm -rf",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
		action:   "deny",
		message:  "Recursive force delete is forbidden (rm -rf / rm --recursive); it can permanently damage the system or the target machine environment",
		priority: 100,
	},
	{
		name:     "[built-in] Delete critical system directories",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
		action:   "deny",
		message:  "Deleting critical system paths is forbidden",
		priority: 100,
	},
	{
		name:     "[built-in] Disk formatting mkfs",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\bmkfs\b`,
		action:   "deny",
		message:  "Formatting disks is forbidden (mkfs)",
		priority: 100,
	},
	{
		name:     "[built-in] Overwrite disk device dd",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
		action:   "deny",
		message:  "Using dd to overwrite disk devices is forbidden",
		priority: 100,
	},
	{
		name:     "[built-in] Fork bomb",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `:\(\)\s*\{[^}]*:\|:`,
		action:   "deny",
		message:  "Executing a fork bomb is forbidden",
		priority: 100,
	},
	{
		name:     "[built-in] Shutdown / reboot",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
		action:   "deny",
		message:  "Executing shutdown or reboot commands is forbidden",
		priority: 100,
	},
	{
		name:     "[built-in] Kill all processes",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
		action:   "deny",
		message:  "kill -9 -1 or killall -9 is forbidden (kills all processes)",
		priority: 100,
	},
	{
		name:     "[built-in] Disk wipe shred / wipe",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
		action:   "deny",
		message:  "Running shred/wipe erasure against disk devices is forbidden",
		priority: 100,
	},
	{
		name:     "[built-in] Flush firewall rules",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
		action:   "deny",
		message:  "Flushing firewall rules is forbidden (iptables -F / nft flush)",
		priority: 100,
	},
	// ── Database-destructive operations (priority 90) ────────────────────
	{
		name:     "[built-in] SQL DROP DATABASE / TABLE / SCHEMA",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
		action:   "deny",
		message:  "DROP operations are forbidden; they can irreversibly destroy database objects",
		priority: 90,
	},
	{
		name:     "[built-in] SQL TRUNCATE",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
		action:   "deny",
		message:  "TRUNCATE is forbidden; it can wipe all data in a table",
		priority: 90,
	},
	{
		name:     "[built-in] MongoDB drop / dropDatabase",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
		action:   "deny",
		message:  "MongoDB drop operations are forbidden",
		priority: 90,
	},
	{
		name:     "[built-in] Redis FLUSHALL / FLUSHDB",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
		action:   "deny",
		message:  "Redis FLUSHALL / FLUSHDB is forbidden; it can wipe all cached data",
		priority: 90,
	},
	// ── Destructive HTTP requests (priority 80) ──────────────────────────
	// The three common ways an Agent sends a DELETE request:
	//   1. curl -X DELETE / --request DELETE (run directly by the Bash tool or written into a script)
	//   2. Python HTTP client .delete() method
	//   3. method: 'DELETE' / method="DELETE" in JS/generic scripts
	{
		name:     "[built-in] curl / wget sending DELETE requests",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
		action:   "deny",
		message:  "Sending HTTP DELETE requests via curl/wget is forbidden; it may delete data on the target system",
		priority: 80,
	},
	{
		name:     "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
		action:   "deny",
		message:  "Sending DELETE requests with Python HTTP clients is forbidden",
		priority: 80,
	},
	{
		name:     "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
		action:   "deny",
		message:  "Declaring and sending HTTP DELETE requests in scripts is forbidden",
		priority: 80,
	},
	{
		name:     "[built-in] Bulk clear / wipe endpoint paths",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
		action:   "deny",
		message:  "Calling bulk-clear or destroy-style endpoints is forbidden (/clear /wipe /flush /purge etc.)",
		priority: 80,
	},
}

// seedDefaultInterceptRulesV2 migrates the two safety patterns that used to be
// hard-coded in guard.go (destructive shell + data-exfil pipe) into ordinary
// intercept rules. Gated by its own flag so it also lands on DBs that already ran
// v1. Unlike the old guard.go floor, these are plain [built-in] rules — the user can
// disable or delete them. The exfil rule ships DISABLED by default (its
// curl/wget/nc pipe pattern mis-fires on legitimate CTF/pentest reverse-shell and
// data-transfer pipes); enable it manually when exfil gating is actually wanted.
func (d *DB) seedDefaultInterceptRulesV2(ctx context.Context) error {
	v, _, err := d.getSetting(ctx, "intercept_default_rules_v2")
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	rules := []struct {
		name     string
		pattern  string
		action   string
		message  string
		enabled  bool
		priority int
	}{
		{
			name:     "[built-in] Destructive system commands",
			pattern:  `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
			action:   "deny",
			message:  "Destructive command rejected (rm -rf / / mkfs / dd / fork bomb / shutdown-reboot / overwriting disk devices)",
			enabled:  true,
			priority: 100,
		},
		{
			name:     "[built-in] Data exfiltration pipe",
			pattern:  `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
			action:   "deny",
			message:  "Suspected data exfiltration pipe rejected (command output piped out via curl/wget/nc)",
			enabled:  false,
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.ExecContext(ctx, `
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.enabled, r.priority, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.setSetting(ctx, "intercept_default_rules_v2", "done")
}

// seedDefaultInterceptRulesV3 adds the delete-endpoint path rule. The v1 HTTP rules
// only catch the DELETE *method* (curl -X DELETE, requests.delete(, method:'DELETE'),
// and v1's path rule covers only /clear /wipe /flush /purge /truncate /drop /destroy
// /factory-reset /reset-all — so a plain `curl 'http://t/api/user/delete?id=1'` (a
// delete endpoint reached with GET/POST, which is how most web apps expose deletion)
// slipped through every built-in rule. Own flag so it also lands on DBs that already
// ran v1/v2, where editing the v1 seed would have no effect.
//
// The pattern deliberately requires a separator after the verb so /delivery,
// /details, /delta and /delegate do not match, while /deleteAll, /delete_user and
// /delete-user do. destroy is re-covered here because v1's rule does not allow a
// suffix (/destroyAll was missed).
//
// Exported as a package const only so the seeded regex is unit-testable without a DB.
const deleteEndpointPathPattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`

func (d *DB) seedDefaultInterceptRulesV3(ctx context.Context) error {
	v, _, err := d.getSetting(ctx, "intercept_default_rules_v3")
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	const name = "[built-in] Delete-style endpoint paths"
	if _, err := d.ExecContext(ctx, `
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name,
		deleteEndpointPathPattern,
		"Calling delete-style endpoints is forbidden (/delete /remove /unlink /erase etc.), regardless of the HTTP method — most apps' delete endpoints can be triggered with GET/POST and will still really delete target data",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.setSetting(ctx, "intercept_default_rules_v3", "done")
}

// decodeOptionalJSON keeps the readable fields of legacy records when a stored
// JSON value has an unexpected shape. Do not log the stored payload.
func decodeOptionalJSON(raw []byte, dst any, field string) {
	if err := json.Unmarshal(raw, dst); err != nil {
		slog.Warn("could not decode optional database field", "field", field, "err", err)
	}
}
