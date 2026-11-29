package traffic

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

const (
	archiveVersionV1 = 1
	archiveVersionV2 = 2
)

// ArchiveSnapshot is the portable traffic subset embedded in one task archive.
// Large content-addressed bodies are copied alongside this manifest rather than
// base64-encoded, preserving deduplication and allowing the tar writer to stream.
type ArchiveSnapshot struct {
	Version   int               `json:"version"`
	Exchanges []ArchiveExchange `json:"exchanges"`
	Blobs     []string          `json:"blobs"`
}

type ArchiveExchange struct {
	ID             string  `json:"id"`
	TS             int64   `json:"ts"`
	Host           string  `json:"host"`
	Method         string  `json:"method"`
	URLTemplate    string  `json:"url_template"`
	URL            string  `json:"url"`
	Status         int     `json:"status"`
	ContentType    string  `json:"content_type"`
	ReqLen         int     `json:"req_len"`
	RespLen        int     `json:"resp_len"`
	ReqHead        string  `json:"req_head"`
	ReqBody        []byte  `json:"req_body,omitempty"`
	ReqBlob        string  `json:"req_blob,omitempty"`
	RespHead       string  `json:"resp_head"`
	RespBody       []byte  `json:"resp_body,omitempty"`
	RespBlob       string  `json:"resp_blob,omitempty"`
	Rewritten      bool    `json:"rewritten,omitempty"`
	RewriteRuleIDs []int64 `json:"rewrite_rule_ids,omitempty"`
}

// ExportHosts writes an exact-host snapshot to dir. It holds the traffic writer
// lock while reading SQLite and blobs, so each body and its index row come from
// one consistent point in time.
func (t *Traffic) ExportHosts(hosts []string, dir string) (int64, error) {
	ctx := context.Background()
	if t == nil || len(hosts) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	archive, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer closeAfterUse(archive)
	if err := archive.MkdirAll("blobs", 0o700); err != nil {
		return 0, err
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	snapshot := ArchiveSnapshot{Version: archiveVersionV2}
	blobs, err := t.collectArchiveExchanges(ctx, hosts, &snapshot)
	if err != nil {
		return 0, err
	}
	for i := range snapshot.Exchanges {
		rewritten, ruleIDs, err := t.rewriteInfo(ctx, snapshot.Exchanges[i].ID)
		if err != nil {
			return 0, err
		}
		if rewritten {
			snapshot.Exchanges[i].Rewritten = true
			snapshot.Exchanges[i].RewriteRuleIDs = ruleIDs
		}
	}
	if err := t.exportArchiveBlobs(archive, blobs, &snapshot); err != nil {
		return 0, err
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return 0, err
	}
	if err := archive.WriteFile("traffic.json", raw, 0o600); err != nil {
		return 0, err
	}
	return int64(len(snapshot.Exchanges)), nil
}

func (t *Traffic) collectArchiveExchanges(ctx context.Context, hosts []string, snapshot *ArchiveSnapshot) (map[string]struct{}, error) {
	unique := uniqueArchiveHosts(hosts)
	encodedHosts, err := json.Marshal(unique)
	if err != nil {
		return nil, err
	}
	rows, err := t.db.QueryContext(ctx, `SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path
FROM exchanges WHERE host IN (SELECT value FROM json_each(?)) ORDER BY ts,id`, string(encodedHosts))
	if err != nil {
		return nil, err
	}
	defer func() { logCloseErr(rows.Close()) }()
	blobs := map[string]struct{}{}
	for rows.Next() {
		item, err := t.readArchiveExchange(ctx, rows)
		if err != nil {
			return nil, err
		}
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash != "" {
				blobs[hash] = struct{}{}
			}
		}
		snapshot.Exchanges = append(snapshot.Exchanges, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return blobs, nil
}

// ImportArchive imports only missing exchange IDs. Current hot rows always win,
// and repeated restore attempts are safe after a partial external failure.
// Version 1 archives carry no rewrite provenance (imported as unrewritten).
// Version 2 archives carry per-exchange rewritten + rewrite_rule_ids and
// reconstruct minimal applied rows in exchange_rewrites (phase='archived',
// outcome='applied', rule_snapshot=NULL) so RewriteInfo and the rewritten list
// filter return the same provenance without inventing a rule snapshot.
func (t *Traffic) ImportArchive(dir string) (int64, error) {
	ctx := context.Background()
	if t == nil {
		return 0, nil
	}
	archive, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer closeAfterUse(archive)
	raw, err := archive.ReadFile("traffic.json")
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return 0, err
	}
	if snapshot.Version != archiveVersionV1 && snapshot.Version != archiveVersionV2 {
		return 0, fmt.Errorf("unsupported traffic archive version %d", snapshot.Version)
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if err := t.importArchiveBlobs(archive, snapshot.Blobs); err != nil {
		return 0, err
	}
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer rollbackUnlessCommitted(tx)
	var imported int64
	for _, item := range snapshot.Exchanges {
		added, err := t.importArchiveExchange(ctx, tx, item, snapshot.Version)
		if err != nil {
			return imported, err
		}
		if added {
			imported++
		}
	}
	if err := tx.Commit(); err != nil {
		return imported, err
	}
	return imported, nil
}

func (t *Traffic) importArchiveBlobs(archive *os.Root, blobs []string) error {
	for _, hash := range blobs {
		if !blobHashRe.MatchString(hash) {
			return fmt.Errorf("invalid archived traffic blob %q", hash)
		}
		data, err := archive.ReadFile(filepath.Join("blobs", hash+".bin"))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != hash {
			return fmt.Errorf("traffic blob checksum mismatch: %s", hash)
		}
		if err := t.storeSpilledBlob(hash, data); err != nil {
			return err
		}
	}
	return nil
}

// insertArchivedRewriteProvenance writes minimal applied rows so RewriteInfo
// and the traffic list's rewritten flag/filter return the exact archived
// provenance without fabricating a rule snapshot or request/response phase.
func insertArchivedRewriteProvenance(ctx context.Context, tx *sql.Tx, exchangeID string, ruleIDs []int64) error {
	ids := normalizeArchiveRuleIDs(ruleIDs)
	if len(ids) == 0 {
		_, err := tx.ExecContext(ctx, `INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES(?,0,'archived',NULL,'applied','archived')`, exchangeID)
		return err
	}
	for seq, rid := range ids {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES(?,?,'archived',?,'applied','archived')`, exchangeID, seq, rid); err != nil {
			return err
		}
	}
	return nil
}

func (t *Traffic) readArchiveExchange(ctx context.Context, rows *sql.Rows) (ArchiveExchange, error) {
	var item ArchiveExchange
	var legacyPath string
	if err := rows.Scan(&item.ID, &item.TS, &item.Host, &item.Method, &item.URLTemplate,
		&item.URL, &item.Status, &item.ContentType, &item.ReqLen, &item.RespLen, &legacyPath); err != nil {
		return item, err
	}
	var reqBlob, respBlob sql.NullString
	err := t.db.QueryRowContext(ctx, `SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob
FROM exchange_bodies WHERE id=?`, item.ID).Scan(&item.ReqHead, &item.ReqBody, &reqBlob, &item.RespHead, &item.RespBody, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacyPath) != "" {
		req, resp, readErr := t.readLegacyExchange(legacyPath)
		if readErr != nil {
			return item, readErr
		}
		item.ReqHead, item.RespHead = string(req), string(resp)
	} else if err != nil {
		return item, err
	}
	item.ReqBlob, item.RespBlob = reqBlob.String, respBlob.String
	return item, nil
}

func (t *Traffic) exportArchiveBlobs(archive *os.Root, blobs map[string]struct{}, snapshot *ArchiveSnapshot) error {
	if len(blobs) == 0 {
		return nil
	}
	snapshot.Blobs = make([]string, 0, len(blobs))
	for hash := range blobs {
		snapshot.Blobs = append(snapshot.Blobs, hash)
	}
	sort.Strings(snapshot.Blobs)
	for _, hash := range snapshot.Blobs {
		data, err := t.readBlob(hash)
		if err != nil {
			return err
		}
		if err := archive.WriteFile(filepath.Join("blobs", hash+".bin"), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (t *Traffic) importArchiveExchange(ctx context.Context, tx *sql.Tx, item ArchiveExchange, version int) (bool, error) {
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, item.ID, item.TS, item.Host, item.Method, item.URLTemplate,
		item.URL, item.Status, item.ContentType, item.ReqLen, item.RespLen)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, item.ID, item.ReqHead, item.ReqBody, nullIfEmpty(item.ReqBlob),
		item.RespHead, item.RespBody, nullIfEmpty(item.RespBlob)); err != nil {
		return false, err
	}
	for _, hash := range []string{item.ReqBlob, item.RespBlob} {
		if hash != "" {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, item.ID); err != nil {
				return false, err
			}
		}
	}
	if version >= archiveVersionV2 && item.Rewritten {
		if err := insertArchivedRewriteProvenance(ctx, tx, item.ID, item.RewriteRuleIDs); err != nil {
			return false, err
		}
	}
	if t.fts {
		var rowID int64
		if err := tx.QueryRowContext(ctx, `SELECT rowid FROM exchanges WHERE id=?`, item.ID).Scan(&rowID); err != nil {
			return false, err
		}
		content := strings.Join([]string{item.URL, item.ReqHead, string(item.ReqBody), item.RespHead, string(item.RespBody)}, "\n")
		if _, err := tx.ExecContext(ctx, `INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, content); err != nil {
			return false, err
		}
	}
	return true, nil
}

func normalizeArchiveRuleIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func uniqueArchiveHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}
