package handler

import (
	"net/http"

	"github.com/vmysterio/algocore/internal/service"
)

type AuthHandler struct {
	authService *service.AuthService
}

func NewAuthHandler(
	authService *service.AuthService,
) *AuthHandler {
	return &AuthHandler{
		authService: authService,
	}
}

func (h *AuthHandler) StartLogin(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	loginURL, err := h.authService.StartLogin()
	if err != nil {
		http.Error(w, "Unable to start FYERS login", http.StatusInternalServerError)
		return
	}

	http.Redirect(
		w,
		r,
		loginURL,
		http.StatusFound,
	)
}

func (h *AuthHandler) Callback(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	query := r.URL.Query()

	authCode := query.Get("auth_code")
	state := query.Get("state")

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if err := h.authService.CompleteLogin(
		r.Context(),
		authCode,
		state,
	); err != nil {
		http.Error(
			w,
			"FYERS authentication failed",
			http.StatusUnauthorized,
		)
		return
	}

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("FYERS authentication successful. Token stored."))
}
