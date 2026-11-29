package traffic

import (
	"database/sql"
	"errors"
	"io"
	"log/slog"
)

// closeAfterUse releases a read handle or a handle already being abandoned
// after an error. Callers that publish writes check Close themselves.
func closeAfterUse(c io.Closer) {
	logCloseErr(c.Close())
}

func logCloseErr(err error) {
	if err != nil {
		slog.Debug("[traffic] close resource", "err", err)
	}
}

func rollbackUnlessCommitted(tx *sql.Tx) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		slog.Error("[traffic] rollback transaction", "err", err)
	}
}
