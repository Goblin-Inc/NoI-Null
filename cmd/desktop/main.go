// Command desktop runs the NoI::Null v0.5 Beta cross-platform desktop messenger (Go + Wails).
package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"os"

	"github.com/Goblin-Inc/NoI-Null/internal/app"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
)

//go:embed all:frontend
var assets embed.FS

func init() {
	// Work around WebKitGTK DMABUF Wayland Error 71 on Hyprland/Linux.
	if os.Getenv("WEBKIT_DISABLE_DMABUF_RENDERER") == "" {
		_ = os.Setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
	}
}

func main() {
	relayURL := flag.String("relay", "ws://127.0.0.1:8787/ws", "default blind relay WebSocket URL")
	vaultPath := flag.String("vault", "", "default path to identity.vault")
	flag.Parse()

	frontendFS, err := fs.Sub(assets, "frontend")
	if err != nil {
		fmt.Fprintf(os.Stderr, "asset error: %v\n", err)
		os.Exit(1)
	}

	svc := app.NewService(*relayURL, *vaultPath)

	err = wails.Run(&options.App{
		Title:            "NoI::Null",
		Width:            1120,
		Height:           720,
		MinWidth:         820,
		MinHeight:        540,
		BackgroundColour: &options.RGBA{R: 13, G: 15, B: 22, A: 255},
		AssetServer: &assetserver.Options{
			Assets: frontendFS,
		},
		OnStartup:  svc.Startup,
		OnShutdown: svc.Shutdown,
		Bind: []any{
			svc,
		},
		Linux: &linux.Options{
			WindowIsTranslucent: false,
			WebviewGpuPolicy:    linux.WebviewGpuPolicyOnDemand,
			ProgramName:         "noi-null-desktop",
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "NoI::Null desktop error: %v\n", err)
		os.Exit(1)
	}
}
