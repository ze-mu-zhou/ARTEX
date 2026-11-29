package db

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
)

// activityOutboxMaxAttempts is how many times a row may fail AppendActivity
// before it is dropped. One stuck row must not sit at the head of the queue
// and keep every later row from being replayed.
const activityOutboxMaxAttempts = 5

// activityOutboxPayload is Activity plus Detail. Activity.Detail is omitted
// from ordinary JSON (the list payload stays small); the outbox has to keep it
// so a replayed row is the same step that failed to store.
type activityOutboxPayload struct {
	Activity

	Detail string `json:"detail,omitempty"`
}

func marshalActivity(a Activity) ([]byte, error) {
	return json.Marshal(activityOutboxPayload{Activity: a, Detail: a.Detail})
}

func unmarshalActivity(raw []byte) (Activity, error) {
	var payload activityOutboxPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Activity{}, err
	}
	a := payload.Activity
	a.Detail = payload.Detail
	return a, nil
}

// EnqueueActivity keeps one activity that AppendActivity could not store.
func (s *ExplorationStore) EnqueueActivity(a Activity, cause string) error {
	if s == nil || s.db == nil {
		return errors.New("activity outbox: no store")
	}
	raw, err := marshalActivity(a)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(context.Background(), `INSERT INTO activity_outbox (exploration_id, payload, last_error) VALUES ($1, $2::jsonb, $3)`, s.expID, string(raw), cause)
	return err
}

// FlushActivityOutbox inserts queued activities in order and deletes each row
// that lands. The insert and the delete commit together, so a crash cannot
// leave the activity stored and the outbox row still queued. A row that still
// cannot be inserted stays, with its attempt count increased, and the flush
// continues with the next row. After activityOutboxMaxAttempts the row is
// dropped and logged. A payload that cannot be decoded is discarded.
func (s *ExplorationStore) FlushActivityOutbox() (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("activity outbox: no store")
	}
	ctx := context.Background()
	rows, err := s.db.QueryContext(ctx, `SELECT id, payload, attempts FROM activity_outbox WHERE exploration_id=$1 ORDER BY id`, s.expID)
	if err != nil {
		return 0, err
	}
	defer func() { logCloseErr("query rows", rows.Close()) }()
	type item struct {
		id       int64
		payload  []byte
		attempts int
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.payload, &it.attempts); err != nil {
			return 0, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	stored := 0
	for _, it := range items {
		a, err := unmarshalActivity(it.payload)
		if err != nil {
			if _, delErr := s.db.ExecContext(ctx, `DELETE FROM activity_outbox WHERE id=$1`, it.id); delErr != nil {
				return stored, delErr
			}
			continue
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return stored, err
		}
		if _, err := s.appendActivity(tx, a); err != nil {
			rollbackTx(tx)
			if retryErr := s.recordOutboxFailure(ctx, it.id, it.attempts+1, err); retryErr != nil {
				return stored, retryErr
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM activity_outbox WHERE id=$1`, it.id); err != nil {
			rollbackTx(tx)
			return stored, err
		}
		if err := tx.Commit(); err != nil {
			return stored, err
		}
		stored++
	}
	return stored, nil
}

func (s *ExplorationStore) recordOutboxFailure(ctx context.Context, id int64, next int, cause error) error {
	if next >= activityOutboxMaxAttempts {
		slog.Error("[activity] outbox entry dropped", "outbox_id", id, "exploration_id", s.expID, "attempts", next, "err", cause)
		_, err := s.db.ExecContext(ctx, `DELETE FROM activity_outbox WHERE id=$1`, id)
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE activity_outbox SET attempts=$2, last_error=$3 WHERE id=$1`, id, next, cause.Error())
	return err
}
