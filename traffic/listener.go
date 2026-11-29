package traffic

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
)

// trackedListener owns the listener and the connections that must close on shutdown.
type trackedListener struct {
	ln     net.Listener
	stop   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
	mu     sync.Mutex
	active map[io.Closer]struct{}
}

func newTrackedListener(ln net.Listener) *trackedListener {
	return &trackedListener{ln: ln, stop: make(chan struct{}), active: make(map[io.Closer]struct{})}
}

func (s *trackedListener) Close() error {
	var closeErr error
	s.once.Do(func() {
		close(s.stop)
		closeErr = s.ln.Close()
		s.mu.Lock()
		for c := range s.active {
			closeAfterUse(c)
		}
		s.mu.Unlock()
	})
	s.wg.Wait()
	return closeErr
}

func (s *trackedListener) stopping() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

func (s *trackedListener) trackConn(c io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping() {
		return false
	}
	s.active[c] = struct{}{}
	return true
}

func (s *trackedListener) untrackConn(c io.Closer) {
	s.mu.Lock()
	delete(s.active, c)
	s.mu.Unlock()
}

func (s *trackedListener) serve(acceptError string, handleConn func(net.Conn)) {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.stopping() || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			slog.Error(acceptError, "err", err)
			return
		}
		if !s.trackConn(conn) {
			closeAfterUse(conn)
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			defer closeAfterUse(c)
			handleConn(c)
		}(conn)
	}
}
