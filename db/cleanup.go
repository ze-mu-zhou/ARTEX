package db

import (
	"database/sql"
	"errors"
	"io"
	"log/slog"
)

func closeRows(rows *sql.Rows) {
	logCloseErr("query rows", rows.Close())
}

func closeResource(resource io.Closer, name string) {
	logCloseErr(name, resource.Close())
}

func logCloseErr(name string, err error) {
	if err != nil {
		slog.Warn("failed to close "+name, "err", err)
	}
}

func rollbackTx(tx *sql.Tx) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		slog.Warn("failed to roll back transaction", "err", err)
	}
}
