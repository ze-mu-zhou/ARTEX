package db

import (
	"database/sql"
	"errors"
)

// optionalRow maps the database's absence sentinel to the optional pointer
// used by public reads. Preserve the scanner's result for all other errors.
func optionalRow[T any](value *T, err error) (*T, error) {
	if errors.Is(err, sql.ErrNoRows) {
		value, err = nil, nil
	}
	return value, err
}
