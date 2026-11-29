//go:build !unix

package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/gorilla/websocket"
)

const sharedBrowserUsesPipe = false

// startSharedBrowserCDP starts Chromium on non-Unix platforms (where ExtraFiles
// is unavailable) using an ephemeral loopback port, deletes DevToolsActivePort
// immediately after reading it, and routes MCP clients through ARTEX's
// authenticated CDP proxy.
func (b *sharedBrowser) startSharedBrowserCDP(ctx context.Context, cmd *exec.Cmd, profileDir string) (*cdpConn, <-chan struct{}, error) {
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start %s: %w", cmd.Path, err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()

	port, path, err := waitDevToolsPort(ctx, profileDir, exited)
	// Remove DevToolsActivePort immediately so it is not left readable on disk.
	_ = os.Remove(filepath.Join(profileDir, "DevToolsActivePort"))
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, nil, err
	}
	conn, err := dialCDP(ctx, "ws://127.0.0.1:"+port+path, b.onEvent)
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, nil, fmt.Errorf("connect to the browser: %w", err)
	}
	return conn, exited, nil
}

type wsCDPTransport struct {
	ws *websocket.Conn
}

func (t *wsCDPTransport) ReadMessage() ([]byte, error) {
	_, b, err := t.ws.ReadMessage()
	return b, err
}

func (t *wsCDPTransport) WriteMessage(b []byte) error {
	return t.ws.WriteMessage(websocket.TextMessage, b)
}

func (t *wsCDPTransport) Close() error { return t.ws.Close() }

// dialCDP connects to a browser websocket endpoint (ws://127.0.0.1:<port>/devtools/browser/<id>).
func dialCDP(ctx context.Context, wsURL string, onEvent func(method, sessionID string, params json.RawMessage)) (*cdpConn, error) {
	d := websocket.Dialer{ReadBufferSize: 1 << 16, WriteBufferSize: 1 << 16}
	ws, resp, err := d.DialContext(ctx, wsURL, nil)
	if resp != nil {
		logIgnoredErr("close browser handshake response", resp.Body.Close())
	}
	if err != nil {
		return nil, err
	}
	// Screencast frames are JPEG in base64; a large viewport frame can pass 1 MiB.
	ws.SetReadLimit(32 << 20)
	return newCDPConn(&wsCDPTransport{ws: ws}, onEvent), nil
}

// waitDevToolsPort waits for Chromium to write DevToolsActivePort: the port on the
// first line, the browser websocket path on the second.
func waitDevToolsPort(ctx context.Context, profileDir string, exited <-chan struct{}) (string, string, error) {
	profile, err := os.OpenRoot(profileDir)
	if err != nil {
		return "", "", fmt.Errorf("open browser profile: %w", err)
	}
	defer closeQuietly(profile, "browser profile")
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if raw, err := profile.ReadFile("DevToolsActivePort"); err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) >= 2 {
				return strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1]), nil
			}
		}
		select {
		case <-tick.C:
		case <-exited:
			return "", "", errors.New("the browser exited during startup (see the [browser] log lines)")
		case <-deadline.C:
			return "", "", errors.New("the browser did not open its DevTools port within 20s")
		case <-ctx.Done():
			return "", "", ctx.Err()
		}
	}
}
