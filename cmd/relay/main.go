// Command relay runs the standalone Zero-Knowledge, RAM-only NoI::Null relay server (for VPS/LAN).
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Goblin-Inc/NoI-Null/internal/protocol"
	"github.com/Goblin-Inc/NoI-Null/internal/relay"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "listen address (e.g. 127.0.0.1:8787 or :8787)")
	flag.Parse()

	srv := relay.New()
	if err := srv.Start(*addr); err != nil {
		fmt.Fprintf(os.Stderr, "relay error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("◈ NoI::Null Zero-Knowledge Relay (v1.0.1)\n")
	fmt.Printf("  Listening on ws://%s/ws  |  RAM-only, zero logs, max %d conns, max %d MiB/pkt\n",
		srv.Addr(), relay.MaxTotalConns, protocol.MaxEnvelopeBytes/(1024*1024))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	fmt.Println("\n◈ Relay shutting down — volatile RAM cleared.")
	srv.Stop()
}
