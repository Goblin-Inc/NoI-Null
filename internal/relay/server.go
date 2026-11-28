// Package relay provides the reusable, RAM-only, Zero-Knowledge WebSocket relay server.
// It can run standalone (cmd/relay for VPS) or embedded automatically inside the Desktop app.
package relay

import (
	"context"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Goblin-Inc/NoI-Null/internal/protocol"
	"github.com/gorilla/websocket"
)

const (
	MaxTotalConns     = 512
	MaxClientsPerRoom = 64
	MaxRoomsTotal     = 1024
	writeWait         = 5 * time.Second
	pongWait          = 60 * time.Second
	rateBurst         = 25.0
	rateRefillPerSec  = 12.0
)

var validRoomID = regexp.MustCompile(`^[a-f0-9]{32}$`)

type peer struct {
	conn     *websocket.Conn
	send     chan []byte
	roomID   string
	tokens   float64
	lastTick time.Time
}

func (p *peer) allowPacket() bool {
	now := time.Now()
	elapsed := now.Sub(p.lastTick).Seconds()
	p.lastTick = now
	p.tokens += elapsed * rateRefillPerSec
	if p.tokens > rateBurst {
		p.tokens = rateBurst
	}
	if p.tokens < 1.0 {
		return false
	}
	p.tokens -= 1.0
	return true
}

// Server is a self-contained zero-knowledge in-memory relay instance.
type Server struct {
	mu          sync.RWMutex
	rooms       map[string]map[*peer]struct{}
	activeConns atomic.Int64
	httpSrv     *http.Server
	ln          net.Listener
	addr        string
	lanExposed  bool
}

// New creates a new idle Relay Server.
func New() *Server {
	return &Server{rooms: make(map[string]map[*peer]struct{})}
}

func (s *Server) join(p *peer, roomID string) bool {
	if !validRoomID.MatchString(roomID) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if p.roomID != "" && p.roomID != roomID {
		s.leaveLocked(p)
	}
	members, ok := s.rooms[roomID]
	if !ok {
		if len(s.rooms) >= MaxRoomsTotal {
			return false
		}
		members = make(map[*peer]struct{})
		s.rooms[roomID] = members
	}
	if len(members) >= MaxClientsPerRoom {
		return false
	}
	members[p] = struct{}{}
	p.roomID = roomID
	return true
}

func (s *Server) leaveLocked(p *peer) {
	if p.roomID == "" {
		return
	}
	if members, ok := s.rooms[p.roomID]; ok {
		delete(members, p)
		if len(members) == 0 {
			delete(s.rooms, p.roomID)
		}
	}
	p.roomID = ""
}

func (s *Server) leave(p *peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leaveLocked(p)
}

func (s *Server) broadcast(sender *peer, roomID string, raw []byte) {
	s.mu.RLock()
	members := s.rooms[roomID]
	for p := range members {
		if p == sender {
			continue
		}
		select {
		case p.send <- raw:
		default:
		}
	}
	s.mu.RUnlock()
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if s.activeConns.Add(1) > MaxTotalConns {
		s.activeConns.Add(-1)
		http.Error(w, "relay busy", http.StatusServiceUnavailable)
		return
	}
	defer s.activeConns.Add(-1)

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(protocol.MaxEnvelopeBytes)
	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(pongWait))
	})
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		return conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(writeWait))
	})

	p := &peer{
		conn:     conn,
		send:     make(chan []byte, 32),
		tokens:   rateBurst,
		lastTick: time.Now(),
	}

	go func() {
		defer conn.Close()
		for msg := range p.send {
			_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		}
	}()

	defer func() {
		s.leave(p)
		close(p.send)
		_ = conn.Close()
	}()

	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		if msgType != websocket.TextMessage {
			continue
		}
		if !p.allowPacket() {
			continue
		}
		env, err := protocol.DecodeEnvelope(data)
		if err != nil {
			continue
		}
		switch env.Type {
		case "join":
			s.join(p, env.RoomID)
		case "msg":
			if p.roomID != "" && env.RoomID == p.roomID {
				s.broadcast(p, p.roomID, data)
			}
		}
	}
}

// Start binds the TCP listener synchronously and begins serving in the background.
func (s *Server) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", s.handleWS)
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	s.mu.Lock()
	s.ln = ln
	s.httpSrv = srv
	s.addr = ln.Addr().String()
	s.lanExposed = strings.HasPrefix(addr, "0.0.0.0:") || strings.HasPrefix(addr, ":")
	s.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// Addr returns the bound listen address (e.g. "127.0.0.1:8787").
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.addr
}

// IsLAN returns true if bound on all interfaces (0.0.0.0 / :).
func (s *Server) IsLAN() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lanExposed
}

// Stop shuts down the embedded relay and clears volatile routing state.
func (s *Server) Stop() {
	s.mu.Lock()
	srv := s.httpSrv
	s.httpSrv = nil
	s.ln = nil
	s.rooms = make(map[string]map[*peer]struct{})
	s.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
}

// IsPortReachable checks if a relay is already accepting TCP connections at host:port.
func IsPortReachable(hostPort string) bool {
	c, err := net.DialTimeout("tcp", hostPort, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// FirstLANIP returns the best non-loopback IPv4 address for sharing on Wi-Fi/LAN/VPN.
func FirstLANIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				return ipnet.IP.String()
			}
		}
	}
	return "127.0.0.1"
}
