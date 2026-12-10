// key-scanner is a self-hosted TLS certificate and SSH key scanner. The public
// listener returns results to the requester; the separate admin listener
// exposes the collected request metadata and stored scans.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/RogerBergling/key-scanner/internal/admin"
	"github.com/RogerBergling/key-scanner/internal/config"
	"github.com/RogerBergling/key-scanner/internal/public"
	"github.com/RogerBergling/key-scanner/internal/store"
	"github.com/RogerBergling/key-scanner/internal/webui"
)

var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "key-scanner:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	webui.Version = version
	webui.AssetVersion = version + "-" + commit + "-" + webui.StaticVersion()
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	publicSrv, err := public.New(cfg, st, logger, version)
	if err != nil {
		return fmt.Errorf("public server: %w", err)
	}
	adminSrv, err := admin.New(cfg, st, logger, version)
	if err != nil {
		return fmt.Errorf("admin server: %w", err)
	}

	pubHTTP := &http.Server{
		Addr:              cfg.PublicAddr,
		Handler:           publicSrv,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    128 << 10,
	}
	adminHTTP := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           adminSrv,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    128 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go janitor(ctx, cfg, st, logger)

	errCh := make(chan error, 2)
	go func() {
		logger.Info("public listener", "addr", cfg.PublicAddr, "version", version)
		errCh <- pubHTTP.ListenAndServe()
	}()
	go func() {
		logger.Info("admin listener", "addr", cfg.AdminAddr, "version", version)
		errCh <- adminHTTP.ListenAndServe()
	}()

	if warn := unsafeAdminBind(cfg.AdminAddr); warn != "" {
		logger.Warn(warn, "admin_addr", cfg.AdminAddr)
	}
	logger.Info("configuration loaded",
		"db", st.Path(),
		"tls_ports", cfg.TLSPorts,
		"ssh_ports", cfg.SSHPorts,
		"ssh_live", cfg.SSHLiveEnabled,
		"passkeys", len(cfg.WebAuthnRPIDs) > 0,
		"retention_days", cfg.RetentionDays,
		"max_db_bytes", cfg.MaxDBBytes,
		"commit", commit,
		"build_date", buildDate,
	)

	select {
	case <-ctx.Done():
		logger.Info("shutdown requested")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("listener stopped", "error", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	_ = pubHTTP.Shutdown(shutdownCtx)
	_ = adminHTTP.Shutdown(shutdownCtx)
	publicSrv.Close(shutdownCtx)
	return nil
}

func janitor(ctx context.Context, cfg *config.Config, st *store.Store, logger *slog.Logger) {
	ticker := time.NewTicker(cfg.RetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runJanitor(ctx, cfg, st, logger)
		}
	}
}

func runJanitor(ctx context.Context, cfg *config.Config, st *store.Store, logger *slog.Logger) {
	if cfg.RetentionDays > 0 {
		cutoff := time.Now().Add(-time.Duration(cfg.RetentionDays) * 24 * time.Hour)
		reqs, err := st.DeleteRequestsBefore(ctx, cutoff)
		if err != nil {
			logger.Error("retention: delete requests", "error", err)
		}
		scans, err := st.DeleteScansBefore(ctx, cutoff)
		if err != nil {
			logger.Error("retention: delete scans", "error", err)
		}
		if reqs+scans > 0 {
			logger.Info("retention removed rows", "requests", reqs, "scans", scans)
		}
	}
	if cfg.MaxDBBytes > 0 && st.DBBytes(ctx) > cfg.MaxDBBytes {
		n, err := st.PurgeOldest(ctx, cfg.MaxDBBytes)
		if err != nil {
			logger.Error("retention: trim database", "error", err)
		} else if n > 0 {
			logger.Info("retention trimmed database", "rows", n, "bytes", st.DBBytes(ctx))
		}
	}
	if err := st.PurgeExpiredSessions(ctx); err != nil {
		logger.Error("retention: purge sessions", "error", err)
	}
}

func unsafeAdminBind(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		return "admin listener is bound to all interfaces; keep it private and enforce a firewall/CIDR allowlist"
	}
	return ""
}
