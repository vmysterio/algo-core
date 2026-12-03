package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/vmysterio/algocore/internal/broker/fyers"
	"github.com/vmysterio/algocore/internal/config"
	"github.com/vmysterio/algocore/internal/handler"
	"github.com/vmysterio/algocore/internal/repository"
	"github.com/vmysterio/algocore/internal/service"
)

func main() {

	//1. Load application configuration
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatal(err)
	}

	//2. Initialize redis client
	redisClient := redis.NewClient(&redis.Options{
		Addr:     cfg.RedisAddr,
		Password: cfg.RedisPassword,
		DB:       cfg.RedisDB,
	})

	defer redisClient.Close()

	//3. Verify redis connection
	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)

	defer cancel()

	if err := redisClient.Ping(ctx).Err(); err != nil {
		log.Fatalf("redis connection failed: %v", err)
	}

	log.Println("Redis connected successfully")

	//4. Initialize FYERS client
	fyersClient := fyers.NewAuthClient(
		cfg.FyersAppID,
		cfg.FyersAppSecret,
		cfg.FyersRedirectURL,
	)

	//5. Initialize Redis repository
	tokenRepo := repository.NewRedisTokenRepository(
		redisClient,
		"algoCore:fyers",
	)

	//6. Initialize TokenManager
	tokenManager := service.NewTokenManager(
		tokenRepo,
	)

	//7. Initialize AuthService
	authService := service.NewAuthService(
		fyersClient,
		tokenManager,
	)

	//8. Initialize AuthHandler
	authHandler := handler.NewAuthHandler(
		authService,
	)

	//9. Register HTTP routes
	mux := http.NewServeMux()

	mux.HandleFunc(
		"/auth/fyers/login",
		authHandler.StartLogin,
	)

	mux.HandleFunc(
		"/auth/fyers/callback",
		authHandler.Callback,
	)

	server := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Println("AlgoCore server running on :8080")

	if err := server.ListenAndServe(); err != nil &&
		err != http.ErrServerClosed {
		log.Fatal(err)
	}

	// loginUrl := fyersAuth.GenerateLoginURL()

	// fmt.Println("Open the following URL in the browser:")
	// fmt.Println(loginUrl)

	// authCode := os.Getenv("FYERS_AUTH_CODE")
	// if authCode == "" {
	// 	log.Fatal("FYERS_AUTH_CODE is missing")
	// }

	// response, err := fyersAuth.ExchangeAuthCode(authCode)

	// if err != nil {
	// 	log.Fatalf("Failed to generate access token: %v", err)
	// }

	// fmt.Println("Token response received successfully:", response)
}
