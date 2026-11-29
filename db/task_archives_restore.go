package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strconv"
	"strings"
	"time"
)

// CompleteTaskArchive performs the hot-store compaction only after the external
// package has been fully written and checksummed. The task/exploration rows remain
// as minimal ID stubs; all heavyweight task-owned rows move into the package.
func (d *DB) CompleteTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	archivePath, sha256 string,
	originalSize, compressedSize int64,
) error {
	if snapshot == nil || snapshot.FormatVersion != TaskArchiveFormatVersion {
		return ErrTaskArchiveFormatMismatch
	}
	countsRaw, err := json.Marshal(snapshot.DataCounts)
	if err != nil {
		return err
	}
	statsRaw, err := json.Marshal(snapshot.AggregateStats)
	if err != nil {
		return err
	}
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRowContext(ctx, `SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Archiving || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return fmt.Errorf("%w: archive snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	if err := lockArchiveAssetsForDeletion(ctx, tx, taskID); err != nil {
		return err
	}
	if err := deleteArchivedTaskData(ctx, tx, taskID, expID, snapshot.ExclusiveAssetIDs); err != nil {
		return err
	}
	if err := clearArchivedTaskStub(ctx, tx, taskID, expID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_archives SET
	 state=$2,phase='ready',progress=100,error='',archive_path=$3,sha256=$4,
	 original_size=$5,compressed_size=$6,data_counts=$7,aggregate_stats=$8,
	 format_version=$9,archived_at=now(),warnings='[]'
WHERE id=$1`, archiveID, ArchiveReady, archivePath, sha256, originalSize, compressedSize,
		string(countsRaw), string(statsRaw), snapshot.FormatVersion); err != nil {
		return err
	}
	return tx.Commit()
}

func lockArchiveAssetsForDeletion(ctx context.Context, tx *sql.Tx, taskID int64) error {
	var dependent int64
	err := tx.QueryRowContext(ctx, `SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
WHERE relation.source_task_id=$1 LIMIT 1`, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDependent, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Prevent task/asset ownership from changing while exclusivity is rechecked.
	if _, err := tx.ExecContext(ctx, `LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	return nil
}

// RestoreTaskArchive restores PostgreSQL rows from a verified manifest. It is
// idempotent for accounting/traffic retry scenarios and returns non-fatal
// warnings for global objects that intentionally are not recreated.
func (d *DB) RestoreTaskArchive(archiveID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) ([]string, error) {
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, nil)
}

// RestoreTaskArchiveWithLLMRecords restores a v2 package whose heavyweight LLM
// record history is stored as a sequence of JSON objects outside manifest.json.
func (d *DB) RestoreTaskArchiveWithLLMRecords(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if llmRecords == nil {
		return nil, errors.New("nil streamed LLM record reader")
	}
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, llmRecords)
}

func (d *DB) restoreTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if err := validateRestoreManifest(snapshot, llmRecords); err != nil {
		return nil, err
	}
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollbackTx(tx)
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return nil, err
	}
	if err := checkRestoreIdentity(ctx, tx, archiveID, snapshot); err != nil {
		return nil, err
	}
	taskID, expID := snapshot.TaskID, snapshot.ExplorationID
	assetMap, warnings, err := restoreArchiveAssets(tx, taskID, snapshot.Tables["assets"])
	if err != nil {
		return nil, err
	}

	refWarnings, err := restoreArchiveStubs(tx, snapshot, remainingTimeoutSeconds)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, refWarnings...)

	remappedTables, err := remapArchiveAssetReferences(snapshot.Tables, assetMap)
	if err != nil {
		return nil, err
	}
	remappedTables["findings"], err = normalizeArchivedFindingVersions(remappedTables["findings"])
	if err != nil {
		return nil, err
	}
	relationWarnings, err := restoreArchiveRelations(ctx, tx, taskID, expID, remappedTables)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, relationWarnings...)
	if err := restoreFindingTrafficTx(tx, snapshot); err != nil {
		return nil, fmt.Errorf("restore finding traffic: %w", err)
	}
	if err := restoreArchivedAccounting(tx, snapshot, remappedTables, llmRecords); err != nil {
		return nil, err
	}
	if err := restoreInterceptRows(tx, remappedTables["intercept_pending"]); err != nil {
		return nil, err
	}
	if err := markDatabaseRestored(ctx, tx, archiveID, warnings); err != nil {
		return nil, err
	}
	return warnings, tx.Commit()
}

func checkRestoreIdentity(ctx context.Context, tx *sql.Tx, archiveID int64, snapshot *TaskArchiveSnapshot) error {
	var taskID, expID int64
	var state string
	if err := tx.QueryRowContext(ctx, `SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Restoring || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return fmt.Errorf("%w: restore snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	return nil
}

func markDatabaseRestored(ctx context.Context, tx *sql.Tx, archiveID int64, warnings []string) error {
	warningsRaw, err := json.Marshal(warnings)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_archives SET warnings=$2,phase='database_restored',progress=85,error='' WHERE id=$1`, archiveID, string(warningsRaw)); err != nil {
		return err
	}
	return nil
}

func clearArchivedTaskStub(ctx context.Context, tx *sql.Tx, taskID, expID int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE explorations SET description='',goal='',status='open' WHERE id=$1`, expID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE tasks SET
 name='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,
 company_id=NULL,parent_ref=NULL,timeout_seconds=0,coverage_enabled=true,pinned_at=NULL,
 first_run_at=NULL,deadline_at=NULL,archived_at=now(),deleted_at=now()
WHERE id=$1`, taskID); err != nil {
		return err
	}
	return nil
}

func validateRestoreManifest(snapshot *TaskArchiveSnapshot, llmRecords io.Reader) error {
	if snapshot == nil || !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return ErrTaskArchiveFormatMismatch
	}
	streamedLLMRecords := snapshot.StreamedTables["llm_records"]
	if (len(snapshot.StreamedTables) > 0 && snapshot.FormatVersion < 2) ||
		len(snapshot.StreamedTables) > 1 ||
		(len(snapshot.StreamedTables) == 1 && streamedLLMRecords != TaskArchiveLLMRecordsPath) {
		return fmt.Errorf("%w: unsupported streamed table metadata", ErrTaskArchiveFormatMismatch)
	}
	if streamedLLMRecords != "" && llmRecords == nil {
		return fmt.Errorf("%w: streamed LLM records are missing", ErrTaskArchiveFormatMismatch)
	}
	return nil
}

func restoreArchiveStubs(tx *sql.Tx, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) ([]string, error) {
	// The task row exists as an archived stub. Restore its global references only
	// when the current instance still owns them; never recreate categories/profiles.
	taskRows, err := decodeArchiveRows(snapshot.Tables["tasks"])
	if err != nil || len(taskRows) != 1 {
		return nil, fmt.Errorf("restore task row: expected one row: %w", err)
	}
	taskRow := taskRows[0]
	refWarnings, err := sanitizeArchivedTaskRefs(tx, taskRow)
	if err != nil {
		return nil, err
	}

	if err := restoreExplorationStub(tx, snapshot.Tables["explorations"], snapshot.ExplorationID); err != nil {
		return nil, err
	}
	if err := restoreTaskStub(tx, taskRow, snapshot.TaskID, remainingTimeoutSeconds); err != nil {
		return nil, err
	}
	return refWarnings, nil
}

func restoreArchiveRelations(ctx context.Context, tx *sql.Tx, taskID, expID int64, remappedTables map[string]json.RawMessage) ([]string, error) {
	var warnings []string
	// Insert graph rows in foreign-key order. The archived stub has no graph rows,
	// so an ID conflict signals external corruption and must stop the restore.
	if err := insertArchiveTables(tx, remappedTables, "exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity"); err != nil {
		return nil, err
	}
	// Archives can predate migration 0016. Repair the graph and its digests
	// before any restored node becomes visible to readers.
	if _, err := tx.ExecContext(ctx, `SELECT repair_legacy_fact_captures($1)`, expID); err != nil {
		return nil, fmt.Errorf("restore fact provenance: %w", err)
	}
	if warning, err := restoreTaskRelations(tx, taskID, remappedTables["task_relations"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	if err := insertArchiveTables(tx, remappedTables, "side_question_sessions", "side_question_requests"); err != nil {
		return nil, err
	}
	if warning, err := restoreTaskScopes(tx, remappedTables["task_scope"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	if warning, err := restoreTaskLLMProfiles(tx, remappedTables["task_llm_profiles"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	if err := insertArchiveTables(tx, remappedTables, "task_asset_links", "findings"); err != nil {
		return nil, err
	}
	return warnings, nil
}

func deleteArchivedTaskData(ctx context.Context, tx *sql.Tx, taskID, expID int64, exclusiveAssetIDs []int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM intercept_pending WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2`, strconv.FormatInt(taskID, 10), expID); err != nil {
		return err
	}
	for _, query := range []string{
		`DELETE FROM skill_usage WHERE task_id=$1 OR exploration_id=$2`,
		`DELETE FROM tool_usage WHERE task_id=$1 OR exploration_id=$2`,
	} {
		if _, err := tx.ExecContext(ctx, query, taskID, expID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM side_question_sessions WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1`, []any{taskID}},
		{`DELETE FROM task_asset_links WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_llm_profiles WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_scope WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_constraints WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM activity WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM exploration_nodes WHERE exploration_id=$1`, []any{expID}},
	} {
		if _, err := tx.ExecContext(ctx, statement.query, statement.args...); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE $1=ANY(task_ids)`, taskID); err != nil {
		return err
	}
	if len(exclusiveAssetIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM assets asset
WHERE asset.id=ANY($2::bigint[]) AND asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
 SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
 JOIN tasks task ON task.exploration_id=node.exploration_id
 WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL
)`, taskID, exclusiveAssetIDs); err != nil {
			return err
		}
	}
	return nil
}

func sanitizeArchivedTaskRefs(tx *sql.Tx, taskRow map[string]any) ([]string, error) {
	var warnings []string
	categoryID, _ := jsonInt64(taskRow["category_id"])
	if exists, err := rowExists(tx, "task_categories", categoryID); err != nil {
		return nil, err
	} else if categoryID > 0 && !exists {
		taskRow["category_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task category %d has been deleted; restored as uncategorized", categoryID))
	}
	companyID, _ := jsonInt64(taskRow["company_id"])
	if exists, err := rowExists(tx, "companies", companyID); err != nil {
		return nil, err
	} else if companyID > 0 && !exists {
		taskRow["company_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task company %d has been deleted; company association skipped", companyID))
	}
	for _, key := range []string{"llm_profile_id", "active_llm_profile_id"} {
		profileID, _ := jsonInt64(taskRow[key])
		if exists, err := rowExists(tx, "llm_profiles", profileID); err != nil {
			return nil, err
		} else if profileID > 0 && !exists {
			taskRow[key] = nil
			warnings = append(warnings, fmt.Sprintf("LLM profile %d has been deleted; removed from the task configuration", profileID))
		}
	}
	return warnings, nil
}

func restoreArchivedAccounting(tx *sql.Tx, snapshot *TaskArchiveSnapshot, remappedTables map[string]json.RawMessage, llmRecords io.Reader) error {
	if snapshot.StreamedTables["llm_records"] != "" {
		count, err := insertArchiveJSONSequenceRows(tx, "llm_records", llmRecords)
		if err != nil {
			return fmt.Errorf("restore llm_records: %w", err)
		}
		if expected := snapshot.DataCounts["llm_records"]; count != expected {
			return fmt.Errorf("restore llm_records: row count %d does not match manifest %d", count, expected)
		}
	} else if err := insertArchiveRows(tx, "llm_records", remappedTables["llm_records"]); err != nil {
		return fmt.Errorf("restore llm_records: %w", err)
	}
	for _, table := range []string{"llm_usage", "skill_usage", "tool_usage"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return fmt.Errorf("restore %s: %w", table, err)
		}
	}
	return nil
}

func insertArchiveTables(tx *sql.Tx, tables map[string]json.RawMessage, names ...string) error {
	for _, name := range names {
		if err := insertArchiveRows(tx, name, tables[name]); err != nil {
			return fmt.Errorf("restore %s: %w", name, err)
		}
	}
	return nil
}

func restoreExplorationStub(tx *sql.Tx, raw json.RawMessage, expID int64) error {
	_, err := tx.ExecContext(context.Background(), `UPDATE explorations current SET
 description=archived.description,goal=archived.goal,status=archived.status,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::explorations,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, expID, string(firstArchiveRow(raw)))
	return err
}

func restoreTaskStub(tx *sql.Tx, row map[string]any, taskID, remaining int64) error {
	raw, err := json.Marshal(row)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(context.Background(), `UPDATE tasks current SET
 name=archived.name,category_id=archived.category_id,description=archived.description,goal=archived.goal,
 status=archived.status,paused=archived.paused,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=archived.llm_profile_id,active_llm_profile_id=archived.active_llm_profile_id,
 llm_chain_revision=archived.llm_chain_revision,company_id=archived.company_id,parent_ref=archived.parent_ref,
 timeout_seconds=archived.timeout_seconds,plan_heartbeat_seconds=archived.plan_heartbeat_seconds,
 coverage_enabled=archived.coverage_enabled,pinned_at=archived.pinned_at,first_run_at=archived.first_run_at,
 deadline_at=CASE WHEN archived.paused AND $3>0 THEN now()+make_interval(secs=>$3::double precision)
                  ELSE archived.deadline_at END,
 deleted_at=NULL,archived_at=NULL,completed_at=archived.completed_at,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::tasks,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, taskID, string(raw), remaining)
	return err
}

func firstArchiveRow(raw json.RawMessage) json.RawMessage {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 {
		return json.RawMessage("{}")
	}
	return rows[0]
}

func decodeArchiveRows(raw json.RawMessage) ([]map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var rows []map[string]any
	if err := decoder.Decode(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func rowExists(tx *sql.Tx, table string, id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	if table != "task_categories" && table != "llm_profiles" && table != "companies" && table != "tasks" && table != "assets" {
		return false, fmt.Errorf("unsupported archive table %q", table)
	}
	var exists bool
	err := tx.QueryRowContext(context.Background(), `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id=$1)`, id).Scan(&exists)
	return exists, err
}

// archiveDefaults are the columns that did not exist when older archives were
// written. json_populate_recordset inserts NULL for an absent key, bypassing the
// SQL default, and a NOT NULL column then rejects the whole restore.
var archiveDefaults = map[string]map[string]string{
	"side_question_sessions": {"memory": `{}`},
	"side_question_requests": {"context_info": `{}`},
	"findings":               {"report_state": `"none"`},
}

// fillArchiveDefaults restores the default of a column an older archive
// predates, so a restore keeps working across schema additions.
func fillArchiveDefaults(table string, raw json.RawMessage) (json.RawMessage, error) {
	defaults, ok := archiveDefaults[table]
	if !ok || len(raw) == 0 {
		return raw, nil
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	for _, row := range rows {
		for field, def := range defaults {
			if len(row[field]) == 0 || string(row[field]) == "null" {
				row[field] = json.RawMessage(def)
			}
		}
	}
	return json.Marshal(rows)
}

// archiveInsertQuery uses the live column names in both projections. Old
// installations can have a different column order after schema migrations.
func archiveInsertQuery(ctx context.Context, tx *sql.Tx, table string, multiple, skipConflicts bool) (string, error) {
	const query = `SELECT format(
  'INSERT INTO %1$I (%2$s) SELECT %2$s FROM %3$s(NULL::%1$I, $1::json)%4$s',
  $1::text, string_agg(quote_ident(attname), ', ' ORDER BY attnum),
  CASE WHEN $2::boolean THEN 'json_populate_recordset' ELSE 'json_populate_record' END,
  CASE WHEN $3::boolean THEN ' ON CONFLICT DO NOTHING' ELSE '' END)
 FROM pg_catalog.pg_attribute
 WHERE attrelid = $1::text::regclass AND attnum > 0 AND NOT attisdropped
 HAVING count(*) > 0`
	var statement string
	err := tx.QueryRowContext(ctx, query, table, multiple, skipConflicts).Scan(&statement)
	return statement, err
}

func insertArchiveRows(tx *sql.Tx, table string, raw json.RawMessage) error {
	raw, err := fillArchiveDefaults(table, raw)
	if err != nil {
		return err
	}
	allowed := map[string]bool{
		"exploration_nodes": true, "exploration_edges": true, "exploration_anchors": true,
		"task_constraints": true, "activity": true, "task_asset_links": true, "findings": true,
		"llm_records": true, "llm_usage": true, "skill_usage": true, "tool_usage": true,
		"side_question_sessions": true, "side_question_requests": true,
	}
	if !allowed[table] {
		return fmt.Errorf("archive restore table %q is not allowed", table)
	}
	if rawRowCount(raw) == 0 {
		return nil
	}
	ctx := context.Background()
	query, err := archiveInsertQuery(ctx, tx, table, true, false)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, query, string(raw))
	return err
}

func insertArchiveJSONSequenceRows(tx *sql.Tx, table string, reader io.Reader) (int64, error) {
	if table != "llm_records" {
		return 0, fmt.Errorf("archive streamed restore table %q is not allowed", table)
	}
	ctx := context.Background()
	query, err := archiveInsertQuery(ctx, tx, table, false, false)
	if err != nil {
		return 0, err
	}
	statement, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return 0, err
	}
	defer func() { logCloseErr("prepared statement", statement.Close()) }()
	decoder := json.NewDecoder(reader)
	var count int64
	for {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return 0, err
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return 0, errors.New("streamed archive row must be a JSON object")
		}
		if _, err := statement.ExecContext(ctx, string(trimmed)); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

func restoreArchiveAssets(tx *sql.Tx, taskID int64, raw json.RawMessage) (map[int64]int64, []string, error) {
	ctx := context.Background()
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, nil, err
	}
	mapping := make(map[int64]int64, len(rows))
	warnings := []string{}
	if len(rows) == 0 {
		return mapping, warnings, nil
	}
	query, err := archiveInsertQuery(ctx, tx, "assets", false, true)
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			return nil, nil, errors.New("archived asset has invalid id")
		}
		companyID, ok := jsonInt64(row["company_id"])
		if ok && companyID > 0 {
			exists, err := rowExists(tx, "companies", companyID)
			if err != nil {
				return nil, nil, err
			}
			if !exists {
				row["company_id"] = nil
				row["company_source"] = "explicit"
				warnings = append(warnings, fmt.Sprintf("asset %d's company %d has been deleted; restored as unaffiliated", oldID, companyID))
			}
		}
		// Archives taken before normalizeURL stripped userinfo can hold
		// http://user:pass@host URLs. Normalise like the live upserts so the
		// restore neither stores the credential nor misses the clean row.
		if typeName := archiveString(row, "type"); typeName == "service" || typeName == "endpoint" {
			if rawURL, ok := row["url"].(string); ok {
				row["url"] = normalizeURL(rawURL)
			}
		}
		candidate, warning, err := restoreArchiveAssetRow(ctx, tx, query, row, oldID, taskID)
		if err != nil {
			return nil, nil, err
		}
		if warning != "" {
			warnings = append(warnings, warning)
		}
		mapping[oldID] = candidate
	}
	return mapping, warnings, nil
}

func restoreArchiveAssetRow(ctx context.Context, tx *sql.Tx, query string, row map[string]any, oldID, taskID int64) (int64, string, error) {
	var warning string
	if existing, found, err := findArchiveAssetNaturalID(tx, row); err != nil {
		return 0, "", err
	} else if found {
		if _, err := tx.ExecContext(ctx, `UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
			return 0, "", err
		}
		return existing, "", nil
	}
	candidate := oldID
	if exists, err := rowExists(tx, "assets", oldID); err != nil {
		return 0, "", err
	} else if exists {
		if err := tx.QueryRowContext(ctx, `SELECT nextval(pg_get_serial_sequence('assets','id'))`).Scan(&candidate); err != nil {
			return 0, "", err
		}
		row["id"] = candidate
		warning = fmt.Sprintf("asset ID %d is already taken; restored as %d", oldID, candidate)
	}
	row["task_ids"] = mergeJSONTaskID(row["task_ids"], taskID)
	assetRaw, err := json.Marshal(row)
	if err != nil {
		return 0, "", err
	}
	res, err := tx.ExecContext(ctx, query, string(assetRaw))
	if err != nil {
		return 0, "", err
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return 0, "", err
	}
	if inserted == 0 {
		existing, found, findErr := findArchiveAssetNaturalID(tx, row)
		if findErr != nil || !found {
			return 0, "", errors.Join(findErr, fmt.Errorf("could not restore asset %d", oldID))
		}
		candidate = existing
		if _, err := tx.ExecContext(ctx, `UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
			return 0, "", err
		}
	}
	return candidate, warning, nil
}

func mergeJSONTaskID(value any, taskID int64) []int64 {
	out := []int64{}
	seen := map[int64]bool{}
	if values, ok := value.([]any); ok {
		for _, item := range values {
			if id, ok := jsonInt64(item); ok && id > 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	if !seen[taskID] {
		out = append(out, taskID)
	}
	return out
}

func findArchiveAssetNaturalID(tx *sql.Tx, row map[string]any) (int64, bool, error) {
	typeName := archiveString(row, "type")
	var query string
	var args []any
	switch typeName {
	case "root_domain":
		query, args = `SELECT id FROM assets WHERE type='root_domain' AND domain=$1`, []any{archiveString(row, "domain")}
	case "ip":
		query, args = `SELECT id FROM assets WHERE type='ip' AND ip=$1`, []any{archiveString(row, "ip")}
	case "subdomain":
		query, args = `SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2`, []any{archiveString(row, "domain"), archiveString(row, "record_type")}
	case "app":
		if bundle := archiveString(row, "bundle_id"); bundle != "" {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id=$1`, []any{bundle}
		} else {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1`, []any{archiveString(row, "app_name")}
		}
	case "service":
		if archiveString(row, "service_type") == "http" {
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1`, []any{archiveString(row, "url")}
		} else {
			port, _ := jsonInt64(row["port"])
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4`, []any{archiveString(row, "domain"), archiveString(row, "ip"), port, archiveString(row, "service_name")}
		}
	case "endpoint":
		query, args = `SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2`, []any{archiveString(row, "url"), archiveString(row, "method")}
	default:
		return 0, false, fmt.Errorf("unsupported archived asset type %q", typeName)
	}
	var id int64
	err := tx.QueryRowContext(context.Background(), query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

func remapArchiveAssetReferences(tables map[string]json.RawMessage, mapping map[int64]int64) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage, len(tables))
	maps.Copy(out, tables)
	for _, table := range []string{"exploration_anchors", "task_asset_links"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if old, ok := jsonInt64(row["asset_id"]); ok {
				if replacement, exists := mapping[old]; exists {
					row["asset_id"] = replacement
				}
			}
		}
		out[table], err = json.Marshal(rows)
		if err != nil {
			return nil, err
		}
	}
	for _, table := range []string{"exploration_nodes", "findings"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			remapRowAssetIDs(table, row, mapping)
		}
		out[table], err = json.Marshal(rows)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func remapRowAssetIDs(table string, row map[string]any, mapping map[int64]int64) {
	container := row
	if table == "exploration_nodes" {
		payload, ok := row["payload"].(map[string]any)
		if !ok {
			return
		}
		container = payload
	}
	values, ok := container["asset_ids"].([]any)
	if !ok {
		return
	}
	for i, value := range values {
		old, ok := jsonInt64(value)
		if !ok {
			continue
		}
		if replacement, exists := mapping[old]; exists {
			values[i] = replacement
		}
	}
}

func restoreTaskRelations(tx *sql.Tx, taskID int64, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	for _, row := range rows {
		sourceID, valid := jsonInt64(row["source_task_id"])
		var exists bool
		if valid {
			exists, err = liveTaskExists(tx, sourceID)
			if err != nil {
				return nil, err
			}
		}
		if !exists {
			warnings = append(warnings, fmt.Sprintf("source task %d is unavailable; inheritance skipped", sourceID))
			continue
		}
		created := archiveString(row, "created_at")
		if _, err := tx.ExecContext(context.Background(), `INSERT INTO task_relations(task_id,source_task_id,created_at) VALUES($1,$2,COALESCE($3::timestamptz,now())) ON CONFLICT DO NOTHING`, taskID, sourceID, nilIfEmptyString(created)); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func restoreTaskScopes(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	kept := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		companyID, ok := jsonInt64(row["company_id"])
		if ok && companyID > 0 {
			exists, err := rowExists(tx, "companies", companyID)
			if err != nil {
				return nil, err
			}
			if !exists {
				warnings = append(warnings, fmt.Sprintf("company %d has been deleted; associated scope skipped", companyID))
				continue
			}
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	encoded, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	query, err := archiveInsertQuery(ctx, tx, "task_scope", true, true)
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, query, string(encoded))
	return warnings, err
}

func restoreTaskLLMProfiles(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	position := 0
	for _, row := range rows {
		profileID, valid := jsonInt64(row["profile_id"])
		var exists bool
		if valid {
			exists, err = rowExists(tx, "llm_profiles", profileID)
			if err != nil {
				return nil, err
			}
		}
		if !exists {
			warnings = append(warnings, fmt.Sprintf("LLM profile %d has been deleted; chain entry skipped", profileID))
			continue
		}
		taskID, _ := jsonInt64(row["task_id"])
		status := archiveString(row, "status")
		lastError := archiveString(row, "last_error")
		exhaustedAt := archiveString(row, "exhausted_at")
		createdAt := archiveString(row, "created_at")
		updatedAt := archiveString(row, "updated_at")
		if _, err := tx.ExecContext(context.Background(), `INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
	VALUES($1,$2,$3,$4,NULLIF($5,''),$6::timestamptz,COALESCE($7::timestamptz,now()),COALESCE($8::timestamptz,now()))
	ON CONFLICT DO NOTHING`, taskID, profileID, position, status, lastError,
			nilIfEmptyString(exhaustedAt), nilIfEmptyString(createdAt), nilIfEmptyString(updatedAt)); err != nil {
			return nil, err
		}
		position++
	}
	return warnings, nil
}

func restoreInterceptRows(tx *sql.Tx, raw json.RawMessage) error {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		// Archives predating approval snapshots lack this NOT NULL column.
		if source := archiveString(row, "decision_source"); source == "" {
			source = "unknown"
			if row["rule_id"] != nil {
				source = "rule"
			} else if reason := archiveString(row, "reason"); isModelReason(reason) {
				source = "model"
			}
			row["decision_source"] = source
		}
		// Archives predating decided_by lack this NOT NULL column too.
		if row["decided_by"] == nil {
			row["decided_by"] = ""
		}
		if status := archiveString(row, "status"); status == "pending" {
			row["status"] = "timeout"
			row["decided_by"] = "system"
			row["reason"] = "approval timed out while the task was archived"
			row["decided_at"] = time.Now().UTC()
			if audit, ok := row["audit"].(map[string]any); ok {
				audit["effective_action"] = "deny"
				audit["decision_reason"] = "approval timed out while the task was archived"
				audit["execution_status"] = "not_executed"
			}
		} else if audit, ok := row["audit"].(map[string]any); ok && audit["execution_status"] == "awaiting_result" {
			// An archived run cannot resume its former result callback.
			audit["execution_status"] = "unknown"
		}
	}
	if len(rows) == 0 {
		return nil
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	ctx := context.Background()
	query, err := archiveInsertQuery(ctx, tx, "intercept_pending", true, false)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, query, string(encoded))
	return err
}

func liveTaskExists(tx *sql.Tx, id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	var exists bool
	err := tx.QueryRowContext(context.Background(), `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists)
	return exists, err
}

func nilIfEmptyString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

// CompleteTaskArchiveRestore removes compact metadata after every external
// component has been verified and the package has been consumed.
func (d *DB) CompleteTaskArchiveRestore(archiveID int64) error {
	res, err := d.ExecContext(context.Background(), `DELETE FROM task_archives archive USING tasks task
WHERE archive.id=$1 AND archive.task_id=task.id AND task.deleted_at IS NULL AND task.archived_at IS NULL`, archiveID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrTaskArchiveState
	}
	return nil
}

// DeleteTaskArchiveStub permanently removes the cold task after its package has
// been staged for deletion. Dependency protection is rechecked transactionally.
func (d *DB) DeleteTaskArchiveStub(archiveID int64) error {
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRowContext(ctx, `SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Deleting {
		return ErrTaskArchiveState
	}
	var dependent int64
	err = tx.QueryRowContext(ctx, `SELECT task_id FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids) LIMIT 1`, archiveID, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDeleteBlocked, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// As in DeleteTaskCascadePrepared: pins stay as revoked history.
	if err := revokeTaskPins(tx, taskID); err != nil {
		return err
	}
	if err := settleTaskTargetRequests(tx, taskID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tasks WHERE id=$1 AND archived_at IS NOT NULL`, taskID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return err
	}
	return tx.Commit()
}

// ArchivedAggregateStats returns compact summaries used by global dashboards so
// cold data does not disappear from historical totals.
func (d *DB) ArchivedAggregateStats() ([]json.RawMessage, error) {
	rows, err := d.QueryContext(context.Background(), `SELECT archive.aggregate_stats
FROM task_archives archive
JOIN tasks task ON task.id=archive.task_id
WHERE task.archived_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer func() { logCloseErr("query rows", rows.Close()) }()
	var out []json.RawMessage
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}

// archiveString reads optional text fields, which older archives may omit.
func archiveString(row map[string]any, key string) string {
	if value, ok := row[key].(string); ok {
		return value
	}
	return ""
}
