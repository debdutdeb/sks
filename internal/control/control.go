package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/debdutdeb/sks/internal/secret"
)

const (
	maxLineBytes  = 64 * 1024
	clientTimeout = 10 * time.Second
)

// ErrNotRunning indicates no sks daemon is listening on the control socket.
var ErrNotRunning = errors.New("sks daemon is not running")

// Request is a single JSON-encoded command sent over the Unix control socket.
type Request struct {
	Cmd           string            `json:"cmd"`
	Passphrase    string            `json:"passphrase,omitempty"`
	NewPassphrase string            `json:"new_passphrase,omitempty"`
	IfExists      bool              `json:"if_exists,omitempty"`
	Env           map[string]string `json:"env,omitempty"`
}

// Response is returned for each control request.
type Response struct {
	OK      bool   `json:"ok"`
	Locked  bool   `json:"locked,omitempty"`
	Skipped bool   `json:"skipped,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Handler implements the daemon side of control socket commands.
type Handler interface {
	Status() (locked bool)
	Lock() error
	Unlock(pass *secret.Bytes, ifExists bool) (skipped bool, err error)
	Rekey(ctx context.Context, oldPass, newPass *secret.Bytes) error
	SetEnv(env map[string]string)
}

// Server listens on a 0600 Unix domain socket protected by SO_PEERCRED UID verification.
type Server struct {
	path     string
	listener *net.UnixListener
	handler  Handler
	logger   *slog.Logger
	wg       sync.WaitGroup
	closed   chan struct{}
	once     sync.Once
}

// Listen creates and starts a control socket server at sockPath.
// Stale socket files are cleaned up automatically; an already-live socket returns an error.
func Listen(sockPath string, handler Handler, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create runtime directory: %w", err)
	}

	if _, err := os.Stat(sockPath); err == nil {
		conn, derr := net.DialTimeout("unix", sockPath, 500*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("another sks daemon is already listening on %s", sockPath)
		}
		if rerr := os.Remove(sockPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("remove stale socket %s: %w", sockPath, rerr)
		}
	}

	addr := &net.UnixAddr{Name: sockPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen control socket %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod control socket: %w", err)
	}

	s := &Server{
		path:     sockPath,
		listener: ln,
		handler:  handler,
		logger:   logger,
		closed:   make(chan struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	s.logger.Debug("control socket listening", "path", sockPath)
	return s, nil
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("control socket accept error", "error", err)
			continue
		}
		s.wg.Add(1)
		go func(c *net.UnixConn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func verifyPeerUID(conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var (
		ucred   *unix.Ucred
		credErr error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if int(ucred.Uid) != os.Getuid() {
		return fmt.Errorf("unauthorized peer uid %d", ucred.Uid)
	}
	return nil
}

func (s *Server) handleConn(conn *net.UnixConn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(clientTimeout))

	if err := verifyPeerUID(conn); err != nil {
		s.logger.Warn("rejected control socket client", "error", err)
		writeResponse(conn, Response{OK: false, Error: "unauthorized"})
		return
	}

	reader := bufio.NewReaderSize(conn, maxLineBytes)
	line, isPrefix, err := reader.ReadLine()
	if err != nil {
		writeResponse(conn, Response{OK: false, Error: "invalid request"})
		return
	}
	if isPrefix {
		writeResponse(conn, Response{OK: false, Error: "request too large"})
		return
	}

	var req Request
	err = json.Unmarshal(line, &req)
	clear(line)
	if err != nil {
		writeResponse(conn, Response{OK: false, Error: "malformed JSON"})
		return
	}

	resp := s.dispatch(&req)
	writeResponse(conn, resp)
}

func (s *Server) dispatch(req *Request) Response {
	switch req.Cmd {
	case "status":
		return Response{OK: true, Locked: s.handler.Status()}
	case "lock":
		if err := s.handler.Lock(); err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		return Response{OK: true, Locked: true}
	case "unlock":
		pass := secret.NewString(req.Passphrase)
		req.Passphrase = ""
		defer pass.Destroy()

		skipped, err := s.handler.Unlock(pass, req.IfExists)
		if err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		return Response{OK: true, Locked: skipped && s.handler.Status(), Skipped: skipped}
	case "rekey":
		oldPass := secret.NewString(req.Passphrase)
		newPass := secret.NewString(req.NewPassphrase)
		req.Passphrase = ""
		req.NewPassphrase = ""
		defer oldPass.Destroy()
		defer newPass.Destroy()

		if err := s.handler.Rekey(context.Background(), oldPass, newPass); err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		return Response{OK: true, Locked: s.handler.Status()}
	case "set_env":
		s.handler.SetEnv(req.Env)
		return Response{OK: true, Locked: s.handler.Status()}
	default:
		return Response{OK: false, Error: fmt.Sprintf("unknown command %q", req.Cmd)}
	}
}

func writeResponse(conn net.Conn, resp Response) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = conn.Write(b)
}

// Close stops accepting connections, waits for active handlers, and removes the socket file.
func (s *Server) Close() error {
	var err error
	s.once.Do(func() {
		close(s.closed)
		err = s.listener.Close()
		s.wg.Wait()
		_ = os.Remove(s.path)
	})
	return err
}

// IsNotRunning reports whether err indicates no daemon is listening on the socket.
func IsNotRunning(err error) bool {
	if errors.Is(err, ErrNotRunning) || errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	return false
}

func call(sockPath string, req Request) (Response, error) {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
			return Response{}, fmt.Errorf("%w: %s", ErrNotRunning, sockPath)
		}
		return Response{}, fmt.Errorf("connect control socket %s: %w", sockPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(clientTimeout))

	payload, err := json.Marshal(req)
	req.Passphrase = ""
	req.NewPassphrase = ""
	if err != nil {
		return Response{}, err
	}
	payload = append(payload, '\n')
	_, err = conn.Write(payload)
	clear(payload)
	if err != nil {
		return Response{}, fmt.Errorf("write control request: %w", err)
	}

	line, err := bufio.NewReaderSize(conn, maxLineBytes).ReadBytes('\n')
	if err != nil {
		return Response{}, fmt.Errorf("read control response: %w", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, fmt.Errorf("decode control response: %w", err)
	}
	return resp, nil
}

// Status queries whether the running daemon is locked.
func Status(sockPath string) (locked bool, err error) {
	resp, err := call(sockPath, Request{Cmd: "status"})
	if err != nil {
		return false, err
	}
	if !resp.OK {
		return false, errors.New(resp.Error)
	}
	return resp.Locked, nil
}

// Lock instructs the running daemon to lock the vault.
func Lock(sockPath string) error {
	resp, err := call(sockPath, Request{Cmd: "lock"})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

// Unlock sends pass to the running daemon to unlock the vault.
func Unlock(sockPath string, pass *secret.Bytes, ifExists bool) (skipped bool, err error) {
	resp, err := call(sockPath, Request{
		Cmd:        "unlock",
		Passphrase: pass.StringValue(),
		IfExists:   ifExists,
	})
	if err != nil {
		return false, err
	}
	if !resp.OK {
		return false, errors.New(resp.Error)
	}
	return resp.Skipped, nil
}

// Rekey instructs the running daemon to rotate the vault passphrase in place.
func Rekey(sockPath string, oldPass, newPass *secret.Bytes) error {
	resp, err := call(sockPath, Request{
		Cmd:           "rekey",
		Passphrase:    oldPass.StringValue(),
		NewPassphrase: newPass.StringValue(),
	})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

// SetEnv sends environment variables (such as DISPLAY/XAUTHORITY) to the running daemon.
func SetEnv(sockPath string, env map[string]string) error {
	resp, err := call(sockPath, Request{Cmd: "set_env", Env: env})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}
