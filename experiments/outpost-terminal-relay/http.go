package relay

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	conversationPath   = "/v1/conversations/fixture/terminal"
	maxInput           = 1024
	queueDepth         = 8
	attachmentLifetime = 2 * time.Minute
)

type attachment struct {
	lease       string
	ctx         context.Context
	cancel      context.CancelFunc
	rex         *rexTerminal
	commandBusy atomic.Bool
}

type relayHandler struct {
	token  string
	dst    target
	mu     sync.Mutex
	active *attachment
}

func (h *relayHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if subtle.ConstantTimeCompare([]byte(req.Header.Get("Authorization")), []byte("Bearer "+h.token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch req.RequestURI {
	case conversationPath:
		if req.Method == http.MethodGet && req.ContentLength == 0 {
			h.attach(w, req)
			return
		}
	case conversationPath + "/input", conversationPath + "/resize":
		if req.Method == http.MethodPost {
			h.command(w, req)
			return
		}
	default:
		http.NotFound(w, req)
		return
	}
	http.Error(w, "unsupported terminal operation", http.StatusMethodNotAllowed)
}

func (h *relayHandler) attach(w http.ResponseWriter, req *http.Request) {
	ctx, cancel := context.WithTimeout(req.Context(), attachmentLifetime)
	var seed [16]byte
	rand.Read(seed[:])
	view := &attachment{lease: hex.EncodeToString(seed[:]), ctx: ctx, cancel: cancel}
	h.mu.Lock()
	if h.active != nil {
		h.mu.Unlock()
		cancel()
		http.Error(w, "terminal already attached", http.StatusConflict)
		return
	}
	h.active = view
	h.mu.Unlock()
	defer func() {
		cancel()
		h.mu.Lock()
		h.active = nil
		h.mu.Unlock()
	}()

	start, end := context.WithTimeout(ctx, 4*time.Second)
	upstream, initial, err := attachRex(start, h.dst)
	end()
	if err != nil {
		// Errors can contain paths or upstream protocol detail. Keep them private.
		fmt.Fprintln(os.Stderr, "Rex attachment:", err)
		http.Error(w, "fixture attachment failed", http.StatusBadGateway)
		return
	}
	defer func() {
		upstream.close()
		// Bound the final HTTP chunk even when the stream expired idle.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Second))
	}()

	h.mu.Lock()
	view.rex = upstream
	h.mu.Unlock()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Outpost-Attachment", view.lease)
	if writeFrame(w, initial) != nil {
		return
	}

	pending := make(chan frame, queueDepth)
	go pump(view, pending)
	for {
		select {
		case <-ctx.Done():
			return
		case <-upstream.closed:
			return
		case next, ok := <-pending:
			if !ok || ctx.Err() != nil || writeFrame(w, next) != nil {
				return
			}
		}
	}
}

// Each viewer has a bounded queue and its own Rex stream. A client that
// falls behind loses its attachment and can request a new snapshot.
func pump(view *attachment, pending chan<- frame) {
	defer close(pending)
	for view.ctx.Err() == nil {
		next, err := view.rex.stream.next()
		if err != nil {
			return
		}
		select {
		case pending <- next:
		default:
			view.cancel()
			return
		}
	}
}

func writeFrame(w http.ResponseWriter, f frame) error {
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	var header [5]byte
	header[0] = f.kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(f.body)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if _, err := w.Write(f.body); err != nil {
		return err
	}
	if err := controller.Flush(); err != nil {
		return err
	}
	return controller.SetWriteDeadline(time.Time{})
}

func (h *relayHandler) command(w http.ResponseWriter, req *http.Request) {
	h.mu.Lock()
	view := h.active
	var upstream *rexTerminal
	if view != nil && req.Header.Get("X-Outpost-Attachment") == view.lease {
		upstream = view.rex
	}
	h.mu.Unlock()
	if upstream == nil || view.ctx.Err() != nil {
		http.Error(w, "attachment is no longer active", http.StatusConflict)
		return
	}
	if !view.commandBusy.CompareAndSwap(false, true) {
		http.Error(w, "another terminal command is pending", http.StatusConflict)
		return
	}
	defer view.commandBusy.Store(false)

	limit := int64(maxInput)
	resize := req.RequestURI == conversationPath+"/resize"
	if resize {
		limit = 4
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, limit))
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			http.Error(w, "terminal command exceeds limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "could not read terminal command", http.StatusBadRequest)
		}
		return
	}
	ctx, cancel := context.WithTimeout(view.ctx, 2*time.Second)
	defer cancel()
	if resize {
		if len(body) != 4 {
			http.Error(w, "expected a four-byte grid", http.StatusBadRequest)
			return
		}
		g := grid{binary.BigEndian.Uint16(body[:2]), binary.BigEndian.Uint16(body[2:])}
		if !g.valid() {
			http.Error(w, "grid outside experiment limits", http.StatusBadRequest)
			return
		}
		_, err = upstream.command(ctx, "resize", map[string]uint16{"columns": g.Cols, "rows": g.Rows})
	} else {
		if len(body) == 0 || !utf8.Valid(body) {
			http.Error(w, "expected UTF-8 terminal input", http.StatusBadRequest)
			return
		}
		var reply json.RawMessage
		reply, err = upstream.command(ctx, "write", map[string]string{"data": string(body)})
		var result struct {
			Written int `json:"bytes_written"`
		}
		if err == nil && (json.Unmarshal(reply, &result) != nil || result.Written != len(body)) {
			err = errors.New("Rex did not acknowledge all input bytes")
		}
	}
	if err != nil {
		// A late reply must never be applied to a subsequent request.
		view.cancel()
		http.Error(w, "fixture command failed", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ServeFixture binds only IPv4 loopback and reads the Rex target from the
// launcher-created directory, never from a client request.
func ServeFixture(ctx context.Context, root string) error {
	token, err := os.ReadFile(filepath.Join(root, "relay-token"))
	if err != nil {
		return err
	}
	tokenText := strings.TrimSpace(string(token))
	if decoded, err := hex.DecodeString(tokenText); err != nil || len(decoded) != 16 {
		return errors.New("expected a generated 16-byte synthetic bearer")
	}
	raw, err := os.ReadFile(filepath.Join(root, "fixture.json"))
	if err != nil {
		return err
	}
	var ids struct {
		Session string `json:"session_id"`
		Windows []struct {
			Blocks []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	if json.Unmarshal(raw, &ids) != nil || ids.Session == "" || len(ids.Windows) != 1 ||
		len(ids.Windows[0].Blocks) != 1 || ids.Windows[0].Blocks[0] == "" {
		return errors.New("expected one fixture session, window and terminal block")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	dst := target{filepath.Join(root, "rex.sock"), ids.Session, ids.Windows[0].Blocks[0]}
	var connections atomic.Int32
	server := &http.Server{
		Handler:           &relayHandler{token: tokenText, dst: dst},
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       3 * time.Second,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    4 << 10,
		ConnState: func(conn net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				if connections.Add(1) > 16 {
					conn.Close()
				}
			case http.StateClosed:
				connections.Add(-1)
			}
		},
	}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	port := listener.Addr().(*net.TCPAddr).Port
	if err := os.WriteFile(filepath.Join(root, "relay-port"), fmt.Appendf(nil, "%d\n", port), 0o600); err != nil {
		return err
	}
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
