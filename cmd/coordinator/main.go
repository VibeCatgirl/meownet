package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"meownet/internal/coordinator"
)

func main() {
	listen := flag.String("listen", envOr("MEOWNET_LISTEN", ":8443"), "primary listen address (HTTPS when -tls=true)")
	httpAddr := flag.String("http", envOr("MEOWNET_HTTP_LISTEN", ":8080"), "optional secondary plain HTTP listen address (empty to disable)")
	dataDir := flag.String("data", envOr("MEOWNET_DATA", "./data/coordinator"), "persistent data directory")
	name := flag.String("name", envOr("MEOWNET_NAME", "MeowNet Coordinator"), "coordinator display name")
	sans := flag.String("sans", envOr("MEOWNET_SANS", ""), "comma-separated public DNS/IP SANs for TLS cert")
	adminToken := flag.String("admin-token", envOr("MEOWNET_ADMIN_TOKEN", ""), "admin bearer token (auto-generated if empty)")
	apiKey := flag.String("api-key", envOr("MEOWNET_API_KEY", ""), "optional bearer API key for /v1/* endpoints")
	useTLS := flag.Bool("tls", envOr("MEOWNET_TLS", "true") == "true", "enable auto-renewing HTTPS TLS certificate")
	hfToken := flag.String("hf-token", envOr("HF_TOKEN", ""), "optional Hugging Face API token")
	flag.Parse()

	var sanList []string
	for _, s := range strings.Split(*sans, ",") {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			sanList = append(sanList, trimmed)
		}
	}

	srv, err := coordinator.NewServer(coordinator.Config{
		ListenAddr: *listen,
		HTTPAddr:   *httpAddr,
		DataDir:    *dataDir,
		Name:       *name,
		PublicSANs: sanList,
		AdminToken: *adminToken,
		APIKey:     *apiKey,
		UseTLS:     *useTLS,
		HFToken:    *hfToken,
	})
	if err != nil {
		log.Fatalf("coordinator init failed: %v", err)
	}

	log.Printf("[coordinator] admin token stored in %s/admin.token", *dataDir)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Run(ctx); err != nil {
		log.Fatalf("coordinator stopped with error: %v", err)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
