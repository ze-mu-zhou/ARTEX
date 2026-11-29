package mcphttp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testTransport func(*http.Request) (*http.Response, error)

func (rt testTransport) RoundTrip(req *http.Request) (*http.Response, error) { return rt(req) }

func TestStreamableRejectsMismatchedJSONID(t *testing.T) {
	c := &Client{url: "https://example.test", http: &http.Client{Transport: testTransport(func(*http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"jsonrpc":"2.0","id":42,"result":{}}`)
		return rec.Result(), nil
	})}}
	result, err := c.call(t.Context(), "tools/list", nil)
	if result != nil || err == nil || !strings.Contains(err.Error(), "response ID 42") {
		t.Fatalf("mismatched ID returned %s, %v", result, err)
	}
}

func TestLegacySSEDisconnect(t *testing.T) {
	for _, tc := range []struct {
		name        string
		awaitingAck bool
		disconnect  error
	}{
		{"EOF awaiting reply", false, io.EOF},
		{"stream cancelled awaiting reply", false, context.Canceled},
		{"disconnect awaiting POST acknowledgement", true, errors.New("injected SSE disconnect")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			posted := make(chan struct{}, 2)
			streamCtx, streamCancel := context.WithCancelCause(t.Context())
			defer streamCancel(nil)
			c := &Client{
				legacySSE: true, messageURL: "https://example.test/messages",
				pending: make(map[int]chan *rpcResponse), streamDone: make(chan struct{}),
				streamCtx: streamCtx, streamCancel: streamCancel,
				http: &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
					posted <- struct{}{}
					if tc.awaitingAck {
						<-r.Context().Done()
						return nil, context.Cause(r.Context())
					}
					rec := httptest.NewRecorder()
					rec.WriteHeader(http.StatusAccepted)
					return rec.Result(), nil
				})},
			}
			go c.readLegacySSE(bufio.NewReader(reader))
			done := make(chan error, 1)
			go func() {
				_, err := c.Tools(ctx)
				done <- err
			}()
			select {
			case <-posted:
			case <-ctx.Done():
				t.Fatal("request did not reach transport")
			}
			if err := writer.CloseWithError(tc.disconnect); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, tc.disconnect) {
				t.Fatalf("in-flight call returned %v", err)
			}
			if _, err := c.Tools(ctx); !errors.Is(err, tc.disconnect) {
				t.Fatalf("call after disconnect returned %v", err)
			}
			if len(posted) != 0 {
				t.Fatal("client posted again after disconnect")
			}
		})
	}
}
