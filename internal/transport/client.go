// Package transport is a deliberately "dumb" WebSocket I/O layer.
// It only sends and receives opaque protocol.Envelope frames and never holds private keys or plaintext.
package transport

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/Goblin-Inc/NoI-Null/internal/protocol"
	"github.com/gorilla/websocket"
)

const (
	writeTimeout = 5 * time.Second
	pingInterval = 25 * time.Second
)

// Client manages a single WebSocket connection to a blind NoI::Null relay.
type Client struct {
	conn   *websocket.Conn
	writeM sync.Mutex
	closed chan struct{}
	once   sync.Once
}

// Dial connects to a relay endpoint (e.g. ws://127.0.0.1:8787/ws or wss://...).
func Dial(ctx context.Context, url string) (*Client, error) {
	dialer := websocket.Dialer{
		HandshakeTimeout: 8 * time.Second,
	}
	conn, _, err := dialer.DialContext(ctx, url, nil)
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(protocol.MaxEnvelopeBytes)
	c := &Client{
		conn:   conn,
		closed: make(chan struct{}),
	}
	go c.pingLoop()
	return c, nil
}

func (c *Client) pingLoop() {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-ticker.C:
			c.writeM.Lock()
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			err := c.conn.WriteMessage(websocket.PingMessage, nil)
			c.writeM.Unlock()
			if err != nil {
				c.Close()
				return
			}
		}
	}
}

// JoinRoom subscribes the connection to an opaque RoomID on the relay.
func (c *Client) JoinRoom(roomID string) error {
	return c.Send(&protocol.Envelope{
		Version: protocol.ProtocolVersion,
		Type:    "join",
		RoomID:  roomID,
	})
}

// Send marshals and writes an envelope with a strict write deadline.
func (c *Client) Send(env *protocol.Envelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if len(raw) > protocol.MaxEnvelopeBytes {
		return protocol.ErrOversized
	}
	c.writeM.Lock()
	defer c.writeM.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	return c.conn.WriteMessage(websocket.TextMessage, raw)
}

// ReadLoop continuously reads envelopes until error or Close.
func (c *Client) ReadLoop(onEnvelope func(env *protocol.Envelope, rawLen int)) error {
	defer c.Close()
	for {
		msgType, data, err := c.conn.ReadMessage()
		if err != nil {
			select {
			case <-c.closed:
				return nil
			default:
				return err
			}
		}
		if msgType != websocket.TextMessage {
			continue
		}
		env, err := protocol.DecodeEnvelope(data)
		if err != nil {
			continue // drop malformed frames silently
		}
		onEnvelope(env, len(data))
	}
}

// Close shuts down the WebSocket connection cleanly.
func (c *Client) Close() error {
	var err error
	c.once.Do(func() {
		close(c.closed)
		err = c.conn.Close()
	})
	return err
}

var ErrDisconnected = errors.New("transport: disconnected")
