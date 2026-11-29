// Package mcphttp contains remote Streamable HTTP and legacy SSE MCP clients.
//
// The core mcp package only speaks stdio; this adapts an HTTP/JSON-RPC MCP server
// to the same tool.CoreTool shape (mcp__server__tool) WITHOUT touching the SDK.
// It implements the MCP "Streamable HTTP" transport: JSON-RPC over HTTP POST, with
// the server free to answer either as application/json or a text/event-stream (SSE)
// carrying the response. Custom headers (e.g. Authorization) come from the MCP
// row's env map, so a bearer token is configured as {"Authorization":"Bearer …"}.
package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const protocolVersion = "2025-11-25"
const legacySSEProtocolVersion = "2024-11-05"

// mcpMaxRPCBytes is the largest JSON-RPC response (JSON body or SSE data
// payload) the client will buffer. A remote MCP server is untrusted.
const mcpMaxRPCBytes = 8 << 20

// ToolName mirrors mcp.ToolName so remote tools share the mcp__server__tool scheme.
func ToolName(server, name string) string { return "mcp__" + server + "__" + name }

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message) }

// Client is a connection to one remote MCP server. New uses Streamable HTTP;
// NewSSE uses the legacy GET /sse + POST /message transport.
type Client struct {
	server  string
	url     string
	headers map[string]string
	http    *http.Client

	mu        sync.Mutex
	nextID    int
	sessionID string
	// initialized is set once initialize succeeds. Until then the
	// MCP-Protocol-Version header is omitted: the spec requires it on requests
	// after initialization, and the offered version already travels in the
	// initialize body.
	initialized bool

	// legacySSE is the pre-2025 MCP SSE transport used by servers such as GSL5.
	legacySSE    bool
	messageURL   string
	streamBody   io.ReadCloser
	streamCtx    context.Context
	streamCancel context.CancelCauseFunc
	streamDone   chan struct{}
	legacyMu     sync.Mutex
	pendingMu    sync.Mutex
	pending      map[int]chan *rpcResponse
	protocol     string
}

func normalizeHeaders(headers map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		clean := strings.TrimSpace(key)
		if clean == "" || strings.ContainsAny(clean, "\r\n") {
			return nil, fmt.Errorf("invalid HTTP header name %q", key)
		}
		out[clean] = value
	}
	return out, nil
}

// originKey returns the scheme, host and effective port of u, in a form two
// URLs can be compared with. Empty means u is not an absolute http(s) URL with
// a host.
func originKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	var port string
	switch scheme {
	case "http":
		port = "80"
	case "https":
		port = "443"
	default:
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	if p := u.Port(); p != "" {
		port = p
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// sameOrigin reports whether u has the same scheme, host and effective port as
// base.
func sameOrigin(base, u *url.URL) bool {
	key := originKey(base)
	return key != "" && key == originKey(u)
}

// redirectPolicy refuses a redirect that leaves the origin of the configured
// endpoint, so a remote MCP server cannot retarget authenticated requests.
func redirectPolicy(base *url.URL) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("mcp: stopped after 10 redirects")
		}
		if !sameOrigin(base, req.URL) {
			return fmt.Errorf("mcp: refusing a redirect to another origin: %s", req.URL.Redacted())
		}
		return nil
	}
}

// parseMCPURL parses and validates a configured MCP endpoint URL.
func parseMCPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("mcp url: %w", err)
	}
	if originKey(u) == "" {
		return nil, fmt.Errorf("mcp url must be an absolute http or https URL with a host: %q", raw)
	}
	return u, nil
}

// New connects to a remote MCP endpoint and performs the initialize handshake.
// headers are sent on every request (Authorization, custom API keys, …).
// When insecure is true, TLS certificate verification is skipped so servers that
// present a self-signed certificate can still be reached (issue #108).
// timeoutSeconds bounds each request (handshake, tools/list, one tools/call); 0
// falls back to the 120s default. Analysis servers with minutes-long tool calls
// raise it per server.
func New(ctx context.Context, server, endpoint string, headers map[string]string, insecure bool, timeoutSeconds int) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	timeout := 120 * time.Second
	if timeoutSeconds > 0 {
		timeout = time.Duration(timeoutSeconds) * time.Second
	}
	base, err := parseMCPURL(endpoint)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: timeout, CheckRedirect: redirectPolicy(base), Transport: mcpTransport(insecure)}
	c := &Client{
		server:   server,
		url:      endpoint,
		headers:  cleanHeaders,
		http:     hc,
		protocol: protocolVersion,
	}
	if err := c.initialize(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// NewSSE connects to the legacy MCP SSE transport: a long-lived GET /sse
// announces a per-session POST /message endpoint, while JSON-RPC responses are
// delivered asynchronously as SSE message events.
func NewSSE(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	base, err := parseMCPURL(sseURL)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{CheckRedirect: redirectPolicy(base), Transport: mcpTransport(insecure)} // the SSE stream is intentionally long-lived.
	// The initializer owns cancellation through the handshake. Close owns
	// the stream once the client has been returned.
	streamCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stopHandshakeCancel := context.AfterFunc(ctx, func() { cancel(ctx.Err()) })
	defer stopHandshakeCancel()
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, sseURL, http.NoBody)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	for k, v := range cleanHeaders {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer closeResponseBody(resp.Body)
		cancel(nil)
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	reader := bufio.NewReader(resp.Body)
	endpoint, err := readSSEEndpoint(reader, base)
	if err != nil {
		cancel(nil)
		return nil, errors.Join(err, resp.Body.Close())
	}
	c := &Client{
		server:       server,
		url:          sseURL,
		headers:      cleanHeaders,
		http:         hc,
		legacySSE:    true,
		messageURL:   endpoint,
		streamBody:   resp.Body,
		streamCancel: cancel,
		streamDone:   make(chan struct{}),
		pending:      make(map[int]chan *rpcResponse),
		streamCtx:    streamCtx,
		protocol:     legacySSEProtocolVersion,
	}
	go c.readLegacySSE(reader)
	if err := c.initialize(ctx); err != nil {
		return nil, errors.Join(err, c.CloseContext(ctx))
	}
	if !stopHandshakeCancel() {
		return nil, errors.Join(ctx.Err(), c.CloseContext(ctx))
	}
	return c, nil
}

// readLimitedLine reads one line, delimiter included, and refuses a line
// longer than max. ReadString would buffer the whole line, and a legacy SSE
// peer can withhold the newline.
func readLimitedLine(r *bufio.Reader, limit int) (string, error) {
	if limit < 0 {
		limit = 0
	}
	var b strings.Builder
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > limit || b.Len() > limit-len(frag) {
			return "", fmt.Errorf("mcp sse line exceeds %d bytes", limit)
		}
		b.Write(frag)
		if err == nil || !errors.Is(err, bufio.ErrBufferFull) || len(frag) == 0 {
			return b.String(), err
		}
	}
}

// readSSEEndpoint reads the message endpoint announced by the SSE stream. The
// endpoint must stay on the origin of the configured SSE URL: the POSTs that
// follow carry the operator's headers, and a remote server must not be able to
// retarget them.
func readSSEEndpoint(r *bufio.Reader, base *url.URL) (string, error) {
	for {
		line, err := readLimitedLine(r, mcpMaxRPCBytes)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		candidate := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if candidate == "" {
			continue
		}
		u, err := url.Parse(candidate)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint URL: %w", err)
		}
		if u.User != nil {
			return "", errors.New("mcp sse endpoint must not carry userinfo")
		}
		abs := u
		if !u.IsAbs() {
			abs = base.ResolveReference(u)
		}
		if !sameOrigin(base, abs) {
			return "", fmt.Errorf("mcp sse endpoint %q is not on the configured origin", abs.Redacted())
		}
		return abs.String(), nil
	}
}

func (c *Client) readLegacySSE(r *bufio.Reader) {
	defer close(c.streamDone)
	for {
		line, err := readLimitedLine(r, mcpMaxRPCBytes)
		if err != nil {
			c.streamCancel(fmt.Errorf("mcp sse stream: %w", err))
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var response rpcResponse
		if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &response); err != nil || response.ID == 0 {
			continue
		}
		c.pendingMu.Lock()
		ch := c.pending[response.ID]
		delete(c.pending, response.ID)
		c.pendingMu.Unlock()
		if ch != nil {
			ch <- &response
		}
	}
}

func (c *Client) initialize(ctx context.Context) error {
	versions := []string{protocolVersion, "2025-06-18"}
	if c.legacySSE {
		versions = []string{legacySSEProtocolVersion}
	}
	for i, version := range versions {
		c.mu.Lock()
		c.protocol = version
		c.mu.Unlock()
		result, err := c.call(ctx, "initialize", map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "artex", "version": "0.2"},
		})
		if err != nil {
			if i+1 < len(versions) && isUnsupportedVersion(err) {
				continue
			}
			return err
		}
		var negotiated struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		c.mu.Lock()
		if json.Unmarshal(result, &negotiated) == nil && negotiated.ProtocolVersion != "" {
			c.protocol = negotiated.ProtocolVersion
		}
		c.initialized = true
		c.mu.Unlock()
		return c.notify(ctx, "notifications/initialized", map[string]any{})
	}
	return errors.New("mcp: no supported protocol version")
}

// isUnsupportedVersion reports whether err is a server rejecting the offered
// protocol version: the spec's "Unsupported protocol version" (JSON-RPC -32602,
// or an HTTP 400 on the MCP-Protocol-Version header) or the
// UNSUPPORTED_PROTOCOL_VERSION code some servers return instead.
func isUnsupportedVersion(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unsupported protocol version") ||
		strings.Contains(msg, "unsupported_protocol_version")
}

// Tools lists the server's tools and adapts them to CoreTools.
func (c *Client) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	raw, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Tools []remoteTool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(res.Tools))
	for _, rt := range res.Tools {
		out = append(out, c.wrap(rt))
	}
	return out, nil
}

type remoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (c *Client) wrap(rt remoteTool) actool.CoreTool {
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	full := ToolName(c.server, rt.Name)
	return actool.Build(actool.Spec{
		Name:        full,
		Description: rt.Description,
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("call MCP tool " + full + "?")
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return c.runTool(ctx, rt.Name, in, tc), nil
		},
	})
}

// runTool reports remote failures in the tool result so the caller can display them.
func (c *Client) runTool(ctx context.Context, name string, in json.RawMessage, tc *actool.ToolContext) actool.Result {
	var args any
	if len(in) > 0 {
		if err := json.Unmarshal(in, &args); err != nil {
			return actool.Errorf("Error: invalid MCP arguments: " + err.Error())
		}
	}
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return actool.Errorf("Error: " + err.Error())
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return actool.Errorf("Error: bad MCP response: " + err.Error())
	}
	var b strings.Builder
	for _, blk := range res.Content {
		b.WriteString(blk.Text)
		if b.Len() > mcpMaxRPCBytes {
			break
		}
	}
	text := b.String()
	// Consistent with built-in/custom tools: oversized output goes through Capture —
	// truncated at the session's MaxOutputChars (default 30000), and when
	// ToolOutputDir is configured the full output spills to disk leaving only the
	// head + pointer, so a large MCP result does not flood the context whole.
	return actool.Result{Content: []llm.ContentBlock{llm.TextBlock(actool.Capture(tc, text))}, IsError: res.IsError}
}

// Call invokes one tool and returns the concatenated text of its content blocks
// (ScopeSentry answers with a single JSON text block). Unlike the CoreTool wrapper
// from Tools(), this bypasses the agent permission (AskUser) layer — it is meant
// for backend batch jobs (e.g. asset sync) that call MCP tools programmatically.
func (c *Client) Call(ctx context.Context, tool string, args any) (string, error) {
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": tool, "arguments": args})
	if err != nil {
		return "", err
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("bad MCP response: %w", err)
	}
	var text strings.Builder
	for _, blk := range res.Content {
		text.WriteString(blk.Text)
	}
	if res.IsError {
		return text.String(), fmt.Errorf("mcp tool %q error: %s", tool, text.String())
	}
	return text.String(), nil
}

// Close terminates the MCP session best-effort (DELETE with the session id, per the
// Streamable HTTP spec). Servers that don't track sessions simply ignore it.
func (c *Client) Close() error {
	return c.CloseContext(context.Background())
}

// CloseContext terminates the session with the caller's cleanup deadline.
func (c *Client) CloseContext(ctx context.Context) error {
	if c.legacySSE {
		if c.streamCancel != nil {
			c.streamCancel(nil)
		}
		var closeErr error
		if c.streamBody != nil {
			closeErr = c.streamBody.Close()
		}
		select {
		case <-c.streamDone:
		case <-time.After(time.Second):
		case <-ctx.Done():
			return errors.Join(ctx.Err(), closeErr)
		}
		return closeErr
	}
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, http.NoBody)
	if err != nil {
		return fmt.Errorf("create MCP session cleanup request: %w", err)
	}
	req.Header.Set("Mcp-Session-Id", sid)
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if resp, err := c.http.Do(req); err == nil {
		if closeErr := resp.Body.Close(); closeErr != nil {
			slog.Debug("close MCP response body", "err", closeErr)
		}
	} else {
		if urlErr, ok := errors.AsType[*url.Error](err); ok {
			err = urlErr.Err
		} // The endpoint URL can contain credentials.
		slog.Debug("MCP session cleanup failed", "err", err)
	}
	return nil
}

// --- JSON-RPC over Streamable HTTP ---

func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.mu.Unlock()
	var resp rpcResponse
	err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}, &resp)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	return resp.Result, nil
}

func (c *Client) notify(ctx context.Context, method string, params any) error {
	return c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", Method: method, Params: params}, nil)
}

// roundTrip POSTs one JSON-RPC frame. When reply is nil (a notification) the
// server replies 202 Accepted with no body. Otherwise the reply is parsed from JSON
// or from an SSE stream, whichever the server chose.
func (c *Client) roundTrip(ctx context.Context, body rpcRequest, reply *rpcResponse) error {
	if c.legacySSE {
		return c.legacyRoundTrip(ctx, body, reply)
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	c.mu.Lock()
	sid := c.sessionID
	initialized, version := c.initialized, c.protocol
	c.mu.Unlock()
	if initialized && version != "" {
		req.Header.Set("Mcp-Protocol-Version", version)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer closeResponseBody(resp.Body)

	// Capture the session id the server assigns on initialize.
	if sid == "" {
		if got := resp.Header.Get("Mcp-Session-Id"); got != "" {
			c.mu.Lock()
			c.sessionID = got
			c.mu.Unlock()
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("mcp http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if reply == nil {
		return nil // notification — no JSON-RPC body to parse
	}
	var decoded *rpcResponse
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		decoded, err = parseSSE(resp.Body, body.ID)
	} else {
		decoded, err = decodeRPC(resp.Body)
	}
	if err != nil {
		return err
	}
	if decoded.ID != body.ID {
		return fmt.Errorf("mcp: response ID %d does not match request ID %d", decoded.ID, body.ID)
	}
	*reply = *decoded
	return nil
}

// decodeRPC reads one JSON-RPC response, refusing a body larger than
// mcpMaxRPCBytes so a remote server cannot force an unbounded allocation.
func decodeRPC(r io.Reader) (*rpcResponse, error) {
	data, err := io.ReadAll(io.LimitReader(r, mcpMaxRPCBytes+1))
	if err != nil {
		return nil, fmt.Errorf("mcp: read json response: %w", err)
	}
	if len(data) > mcpMaxRPCBytes {
		return nil, fmt.Errorf("mcp: json response exceeds %d bytes", mcpMaxRPCBytes)
	}
	var out rpcResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("mcp: decode json response: %w", err)
	}
	return &out, nil
}

// legacyRoundTrip posts to the endpoint announced by GET /sse. The HTTP POST
// only acknowledges receipt; the JSON-RPC response arrives on the SSE stream.
func (c *Client) legacyRoundTrip(ctx context.Context, body rpcRequest, reply *rpcResponse) error {
	// Serializing calls keeps the first implementation deterministic while the
	// shared SSE reader still handles asynchronous delivery.
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()

	if err := context.Cause(c.streamCtx); err != nil {
		return err
	}
	// The POST may still be waiting for its acknowledgement when the SSE
	// reader exits. Interrupt that wait as well as the wait for a reply.
	postCtx, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(c.streamCtx, func() { cancel(context.Cause(c.streamCtx)) })
	defer func() {
		stop()
		cancel(nil)
	}()

	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	var responseCh chan *rpcResponse
	if reply != nil {
		responseCh = make(chan *rpcResponse, 1)
		c.pendingMu.Lock()
		c.pending[body.ID] = responseCh
		c.pendingMu.Unlock()
		defer func() {
			c.pendingMu.Lock()
			delete(c.pending, body.ID)
			c.pendingMu.Unlock()
		}()
	}
	req, err := http.NewRequestWithContext(postCtx, http.MethodPost, c.messageURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer closeResponseBody(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if reply == nil {
		return nil
	}
	select {
	case response := <-responseCh:
		*reply = *response
		return nil
	case <-c.streamCtx.Done():
		// A complete response delivered immediately before EOF still belongs
		// to this request.
		select {
		case response := <-responseCh:
			*reply = *response
			return nil
		default:
			return context.Cause(c.streamCtx)
		}
	case <-ctx.Done():
		return ctx.Err()
	}
}

// parseSSE reads an SSE stream and returns the first data frame that is a JSON-RPC
// response matching wantID (server-to-client requests/notifications are skipped).
func parseSSE(r io.Reader, wantID int) (*rpcResponse, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var dataBuf strings.Builder
	flush := func() (*rpcResponse, bool) {
		if dataBuf.Len() == 0 {
			return nil, false
		}
		payload := dataBuf.String()
		dataBuf.Reset()
		var out rpcResponse
		if err := json.Unmarshal([]byte(payload), &out); err != nil {
			return nil, false
		}
		if out.ID != wantID {
			return nil, false
		}
		return &out, true
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" { // event boundary
			if resp, ok := flush(); ok {
				return resp, nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataBuf.WriteString(strings.TrimSpace(line[len("data:"):]))
			if dataBuf.Len() > mcpMaxRPCBytes {
				return nil, fmt.Errorf("mcp: sse payload exceeds %d bytes", mcpMaxRPCBytes)
			}
		}
	}
	if resp, ok := flush(); ok {
		return resp, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("mcp: no matching response in event stream")
}

func closeResponseBody(body io.Closer) {
	if err := body.Close(); err != nil {
		slog.Debug("close MCP response body", "err", err)
	}
}

func readSnippet(r io.Reader) string {
	b, err := io.ReadAll(io.LimitReader(r, 2048))
	if err != nil {
		slog.Debug("read partial MCP error response", "err", err)
	}
	return strings.TrimSpace(string(b))
}
