package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3gw"
)

type fileConfig struct {
	ListenAddr              string                     `json:"listen_addr"`
	AdminListenAddr         string                     `json:"admin_listen_addr"`
	AllowNonLoopbackListen  bool                       `json:"allow_non_loopback_listen"`
	AllowEmptyPrefixCleanup bool                       `json:"allow_empty_prefix_cleanup"`
	AdminToken              string                     `json:"admin_token"`
	UpstreamEndpoint        string                     `json:"upstream_endpoint"`
	UpstreamBucket          string                     `json:"upstream_bucket"`
	UpstreamAccessKey       string                     `json:"upstream_access_key"`
	UpstreamSecretKey       string                     `json:"upstream_secret_key"`
	UpstreamRegion          string                     `json:"upstream_region"`
	Prefix                  string                     `json:"prefix"`
	LogicalBucket           string                     `json:"logical_bucket"`
	Credentials             map[string]s3gw.Credential `json:"credentials"`
}

func main() {
	configPath := flag.String("config", "", "path to gateway config JSON")
	flag.Parse()
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "fudge-s3gw requires --config")
		os.Exit(2)
	}
	data, err := os.ReadFile(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read config: %v\n", err)
		os.Exit(2)
	}
	var cfg fileConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "parse config: %v\n", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	gateway, err := s3gw.New(ctx, s3gw.Config{
		ListenAddr: cfg.ListenAddr, AdminListenAddr: cfg.AdminListenAddr, AdminToken: cfg.AdminToken,
		AllowNonLoopbackListen: cfg.AllowNonLoopbackListen, AllowEmptyPrefixCleanup: cfg.AllowEmptyPrefixCleanup,
		UpstreamEndpoint: cfg.UpstreamEndpoint, UpstreamBucket: cfg.UpstreamBucket,
		UpstreamAccessKey: cfg.UpstreamAccessKey, UpstreamSecretKey: cfg.UpstreamSecretKey,
		UpstreamRegion: cfg.UpstreamRegion, Prefix: cfg.Prefix, LogicalBucket: cfg.LogicalBucket,
		Credentials: cfg.Credentials,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "create gateway: %v\n", err)
		os.Exit(1)
	}
	s3Server := &http.Server{Handler: gateway.S3Handler(), ReadHeaderTimeout: 30 * time.Second}
	adminServer := &http.Server{Handler: gateway.AdminHandler(), ReadHeaderTimeout: 30 * time.Second}
	s3Listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen s3 %s: %v\n", cfg.ListenAddr, err)
		os.Exit(1)
	}
	adminListener, err := net.Listen("tcp", cfg.AdminListenAddr)
	if err != nil {
		_ = s3Listener.Close()
		fmt.Fprintf(os.Stderr, "listen admin %s: %v\n", cfg.AdminListenAddr, err)
		os.Exit(1)
	}
	type serveResult struct {
		name string
		err  error
	}
	serveErr := make(chan serveResult, 2)
	go func() {
		serveErr <- serveResult{name: "admin server", err: adminServer.Serve(adminListener)}
	}()
	go func() {
		fmt.Fprintf(os.Stderr, "fudge-s3gw ready on %s (admin %s)\n", cfg.ListenAddr, cfg.AdminListenAddr)
		serveErr <- serveResult{name: "s3 server", err: s3Server.Serve(s3Listener)}
	}()
	exitCode := 0
	select {
	case <-ctx.Done():
	case result := <-serveErr:
		if result.err != nil && !errors.Is(result.err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "%s: %v\n", result.name, result.err)
			exitCode = 1
			stop()
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s3Server.Shutdown(shutdownCtx)
	_ = adminServer.Shutdown(shutdownCtx)
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}
