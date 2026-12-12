package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/vmysterio/algocore/internal/broker/fyers"
	"github.com/vmysterio/algocore/internal/config"
	"github.com/vmysterio/algocore/internal/handler"
	"github.com/vmysterio/algocore/internal/job"
	"github.com/vmysterio/algocore/internal/repository"
	"github.com/vmysterio/algocore/internal/service"
)

const (
	redisPrefix      = "algoCore:fyers"
	redisPingTimeout = 5 * time.Second
	shutdownTimeout  = 10 * time.Second
)

// Run connects dependencies, keeps the Fyers session fresh, and serves login.
func Run(ctx context.Context, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	redisClient := redis.NewClient(&redis.Options{
		Addr:         cfg.RedisAddr,
		Password:     cfg.RedisPassword,
		DB:           cfg.RedisDB,
		DialTimeout:  3 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	defer redisClient.Close()

	pingCtx, cancelPing := context.WithTimeout(ctx, redisPingTimeout)
	defer cancelPing()
	if err := redisClient.Ping(pingCtx).Err(); err != nil {
		return fmt.Errorf("redis connection failed: %w", err)
	}
	logger.Info("redis connected", "addr", cfg.RedisAddr, "db", cfg.RedisDB)

	broker, err := fyers.NewClient(cfg.FyersAppID, cfg.FyersAppSecret, cfg.FyersRedirectURL, nil)
	if err != nil {
		return err
	}
	sessions, err := repository.NewRedisSessionStore(redisClient, redisPrefix)
	if err != nil {
		return err
	}
	states, err := repository.NewRedisStateStore(redisClient, redisPrefix)
	if err != nil {
		return err
	}
	sessionService, err := service.NewSessionService(broker, sessions, states, cfg.FyersPIN, logger)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sessionJob := job.NewSessionJob(sessionService, logger)
	go sessionJob.Run(ctx)

	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler.Routes(handler.NewAuthHandler(sessionService, logger)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("algocore listening", "addr", cfg.HTTPAddr)
		errCh <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer shutdownCancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown http server: %w", err)
		}
		return nil
	case err := <-errCh:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("http server: %w", err)
	}
}
