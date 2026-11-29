package agent

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/transcript"
)

// fakeRT records the request it saw and returns a minimal 200 response.
type fakeRT struct{ seen *http.Request }

func (f *fakeRT) RoundTrip(req *http.Request) (*http.Response, error) {
	f.seen = req
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
	}, nil
}

func newReq(ctx context.Context) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.example.com/v1/messages", strings.NewReader("{}"))
	return req
}

func checkSessionRoundTrip(t *testing.T, rt http.RoundTripper, req *http.Request) {
	t.Helper()
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSessionHeaderInjectedFromContext(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base, sessionHeaderKey: "x-session-id"}
	ctx := transcript.WithSessionID(context.Background(), "conv-42")
	checkSessionRoundTrip(t, rt, newReq(ctx))
	if got := base.seen.Header.Get("X-Session-Id"); got != "conv-42" {
		t.Fatalf("x-session-id = %q, want conv-42", got)
	}
}

func TestSessionHeaderSkippedWhenKeyEmpty(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base} // no key configured
	ctx := transcript.WithSessionID(context.Background(), "conv-42")
	checkSessionRoundTrip(t, rt, newReq(ctx))
	// The header name is whatever the user would have set; with no key, nothing
	// session-related is added. Assert the common key stays absent.
	if got := base.seen.Header.Get("X-Session-Id"); got != "" {
		t.Fatalf("unexpected session header %q with empty key", got)
	}
}

func TestSessionHeaderSkippedWhenNoSessionID(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base, sessionHeaderKey: "x-session-id"}
	// Context carries no session id (transcript persistence off).
	checkSessionRoundTrip(t, rt, newReq(context.Background()))
	if got := base.seen.Header.Get("X-Session-Id"); got != "" {
		t.Fatalf("x-session-id = %q, want empty when no session id on context", got)
	}
}
