package agent

import (
	"fmt"
	"io"
	"log/slog"
)

// closeAfterUse releases resources when cleanup cannot change the result.
func closeAfterUse(c io.Closer) {
	if err := c.Close(); err != nil {
		// Transport errors can include private URLs or upstream response text.
		slog.Debug("[agent] resource cleanup failed", "resource_type", fmt.Sprintf("%T", c), "error_type", fmt.Sprintf("%T", err))
	}
}

// logIgnoredErr records best-effort non-fatal errors at debug level.
func logIgnoredErr(op string, err error) {
	if err != nil {
		slog.Debug("[agent] best-effort operation failed", "op", op, "err", err)
	}
}
