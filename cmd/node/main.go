package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"meownet/internal/node"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8787", "local web UI address")
	dataDir := flag.String("data", "", "node config/keys directory (defaults to ~/.meownet)")
	saveDir := flag.String("models-dir", "", "default model download directory")
	coordinator := flag.String("coordinator", "https://144.31.227.142:8443", "default coordinator URL")
	name := flag.String("name", "", "node display name")
	noBrowser := flag.Bool("no-browser", false, "do not auto-open browser on startup")
	flag.Parse()

	app, err := node.NewApp(node.Config{
		ListenAddr:     *listen,
		DataDir:        *dataDir,
		DefaultSaveDir: *saveDir,
		CoordinatorURL: *coordinator,
		DisplayName:    *name,
		OpenBrowser:    !*noBrowser,
	})
	if err != nil {
		log.Fatalf("node init failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := app.Run(ctx); err != nil {
		log.Fatalf("node stopped with error: %v", err)
	}
}
