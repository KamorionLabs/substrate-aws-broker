// Command aws-broker exchanges Agent Substrate actor JWTs, injected by the
// egress gateway, for temporary AWS credentials.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/KamorionLabs/substrate-aws-broker/internal/broker"
)

var (
	listenAddr = flag.String("listen-address", ":8080", "HTTP listen address of the broker")
	healthAddr = flag.String("health-address", ":9090", "HTTP listen address for /healthz")
	configFile = flag.String("config", "", "path to the accounts YAML (required)")
	stsRegion  = flag.String("sts-region", "eu-west-3", "region of the STS endpoint called")
	stsTimeout = flag.Duration("sts-timeout", 5*time.Second, "how long one STS call may take")
	logLevel   = flag.String("log-level", "info", "one of debug, info, warn, error")
)

func main() {
	flag.Parse()
	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintf(os.Stderr, "invalid --log-level %q: %v\n", *logLevel, err)
		os.Exit(2)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	slog.Info("starting aws-broker", slog.String("version", version()))
	if err := run(); err != nil {
		slog.Error("aws-broker exited with error", slog.Any("err", err))
		os.Exit(1)
	}
}

func run() error {
	if *configFile == "" {
		return errors.New("--config is required")
	}
	cfg, err := broker.LoadConfig(*configFile)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	// AssumeRoleWithWebIdentity is not signed: the broker has no AWS
	// credentials, and must not pick any up from its environment.
	awsCfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithRegion(*stsRegion),
		config.WithCredentialsProvider(aws.AnonymousCredentials{}),
	)
	if err != nil {
		return fmt.Errorf("aws config: %w", err)
	}
	b := broker.New(sts.NewFromConfig(awsCfg), cfg, *stsTimeout)

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           b.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      *stsTimeout + 5*time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	health := &http.Server{
		Addr: *healthAddr,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok\n"))
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errc := make(chan error, 2)
	go func() { errc <- fmt.Errorf("broker: %w", srv.ListenAndServe()) }()
	go func() { errc <- fmt.Errorf("health: %w", health.ListenAndServe()) }()
	accounts := make([]string, 0, len(cfg.Accounts))
	for name := range cfg.Accounts {
		accounts = append(accounts, name)
	}
	slog.Info("listening", slog.String("address", *listenAddr), slog.Any("accounts", accounts))

	stop, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	select {
	case <-stop.Done():
		slog.Info("shutting down")
	case err := <-errc:
		return err
	}
	ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	_ = health.Shutdown(ctx)
	return srv.Shutdown(ctx)
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "devel"
}
