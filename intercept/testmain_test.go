package intercept

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// mustMarshal builds JSON fixtures, including those constructed before a subtest starts.
func mustMarshal(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

func TestMain(m *testing.M) {
	// Own database per package (#80), as in db, agent, server and evidence.
	db.SuffixTestDatabase("intercept")
	// A short poll keeps the cross-instance tests fast; production uses 2 s.
	targetPollInterval = 50 * time.Millisecond
	os.Exit(m.Run())
}
