// Command relay runs the Zero-Knowledge, RAM-only NoI::Null relay server.
// It stores ZERO logs, ZERO user identities, and ZERO messages on disk.
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Goblin-Inc/NoI-Null/internal/protocol"
	"github.com/gorilla/websocket"
)

const (
	maxTotalConns     = 512
	maxClientsPerRoom = 64
	maxRoomsTotal     = 1024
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

type hub struct {
	mu          sync.RWMutex
	rooms       map[string]map[*peer]struct{}
	activeConns atomic.Int64
}

func newHub() *hub {
	return &hub{rooms: make(map[string]map[*peer]struct{})}
}

func (h *hub) join(p *peer, roomID string) bool {
	if !validRoomID.MatchString(roomID) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	if p.roomID != "" && p.roomID != roomID {
		h.leaveLocked(p)
	}
	members, ok := h.rooms[roomID]
	if !ok {
		if len(h.rooms) >= maxRoomsTotal {
			return false
		}
		members = make(map[*peer]struct{})
		h.rooms[roomID] = members
	}
	if len(members) >= maxClientsPerRoom {
		return false
	}
	members[p] = struct{}{}
	p.roomID = roomID
	return true
}

func (h *hub) leaveLocked(p *peer) {
	if p.roomID == "" {
		return
	}
	if members, ok := h.rooms[p.roomID]; ok {
		delete(members, p)
		if len(members) == 0 {
			delete(h.rooms, p.roomID)
		}
	}
	p.roomID = ""
}

func (h *hub) leave(p *peer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.leaveLocked(p)
}

func (h *hub) broadcast(sender *peer, roomID string, raw []byte) {
	h.mu.RLock()
	members := h.rooms[roomID]
	for p := range members {
		if p == sender {
			continue
		}
		select {
		case p.send <- raw:
		default:
			// Slow consumer: drop frame rather than stalling the room.
		}
	}
	h.mu.RUnlock()
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

func (h *hub) handleWS(w http.ResponseWriter, r *http.Request) {
	if h.activeConns.Add(1) > maxTotalConns {
		h.activeConns.Add(-1)
		http.Error(w, "relay busy", http.StatusServiceUnavailable)
		return
	}
	defer h.activeConns.Add(-1)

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

	// Writer goroutine
	go func() {
		defer conn.Close()
		for msg := range p.send {
			_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		}
	}()

	// Reader loop (zero logging of IPs, keys, or payloads)
	defer func() {
		h.leave(p)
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
			h.join(p, env.RoomID)
		case "msg":
			if p.roomID != "" && env.RoomID == p.roomID {
				h.broadcast(p, p.roomID, data)
			}
		}
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "listen address (e.g. 127.0.0.1:8787 or :8787)")
	flag.Parse()

	h := newHub()
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", h.handleWS)
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	fmt.Printf("◈ NoI::Null Zero-Knowledge Relay (v1.0)\n")
	fmt.Printf("  Listening on ws://%s/ws  |  RAM-only, zero logs, max %d conns, max %d MiB/pkt\n",
		*addr, maxTotalConns, protocol.MaxEnvelopeBytes/(1024*1024))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		fmt.Println("\n◈ Relay shutting down — volatile RAM cleared.")
		_ = srv.Close()
	}()

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "relay error: %v\n", err)
		os.Exit(1)
	}
}
