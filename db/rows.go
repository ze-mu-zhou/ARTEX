package db

import "database/sql"

// collectRows appends scanned rows to dst, preserving its empty-slice representation.
func collectRows[T any](rows *sql.Rows, dst []T, scan func(*T) error) ([]T, error) {
	defer func() { logCloseErr("query rows", rows.Close()) }()
	for rows.Next() {
		var value T
		if err := scan(&value); err != nil {
			return nil, err
		}
		dst = append(dst, value)
	}
	return dst, rows.Err()
}

// collectRowPairs scans two-column results into a map.
func collectRowPairs[K comparable, V any](rows *sql.Rows) (map[K]V, error) {
	defer func() { logCloseErr("query rows", rows.Close()) }()
	out := make(map[K]V)
	for rows.Next() {
		var key K
		var value V
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	return out, rows.Err()
}

// collectIDs closes the result before the caller's next transaction operation.
func collectIDs(rows *sql.Rows, ids []int64) (result []int64, err error) {
	defer func() {
		if closeErr := rows.Close(); err == nil {
			err = closeErr
		} else {
			logCloseErr("query rows", closeErr)
		}
	}()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
