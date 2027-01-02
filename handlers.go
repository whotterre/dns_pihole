package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

var (
	TotalQueries   uint64
	BlockedQueries uint64
	StartTime      = time.Now()
)

func SetupRoutes(app *http.ServeMux) {
	app.HandleFunc("/blocklist/add", AddToBlocklist)
	app.HandleFunc("/stats", GetStats)
}

func GetStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json")

	if r.Method == "OPTIONS" {
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		return
	}

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	stats := map[string]interface{}{
		"total_queries":   atomic.LoadUint64(&TotalQueries),
		"blocked_queries": atomic.LoadUint64(&BlockedQueries),
		"allowed_queries": atomic.LoadUint64(&TotalQueries) - atomic.LoadUint64(&BlockedQueries),
		"uptime_seconds":  time.Since(StartTime).Seconds(),
	}

	json.NewEncoder(w).Encode(stats)
}

func AddToBlocklist(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json")

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract Client IP
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		clientIP = r.RemoteAddr
	}

	existingID, err := getOrCreateUserID(w, r)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	// Read the request body
	type ListRequest struct {
		Entries []string `json:"entries"`
	}

	var req ListRequest

	err = json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		http.Error(w, "Invalid JSON payload", http.StatusBadRequest)
		return
	}

	if len(req.Entries) > 10000 {
		http.Error(w, "too many entries", http.StatusRequestEntityTooLarge)
		return
	}
	err = CreateBlacklist(existingID, req.Entries)
	if err != nil {
		http.Error(w, "Failed to save blocklist", http.StatusInternalServerError)
		return
	}

	mu.Lock()
	leaseMap[clientIP] = TimeLease{
		UserID:    existingID,
		ExpiresAt: time.Now().Add(leaseDuration),
	}
	mu.Unlock()

	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"success","message":"Blocklist synced and lease activated"}`))
}

func getOrCreateUserID(w http.ResponseWriter, r *http.Request) (string, error) {
	cookie, err := r.Cookie("user_id")
	if err == nil && isValidUserID(cookie.Value) {
		return cookie.Value, nil
	}
	if err != nil && !errors.Is(err, http.ErrNoCookie) {
		return "", err
	}

	id := newUserID()
	http.SetCookie(w, &http.Cookie{
		Name:     "user_id",
		Value:    id,
		Path:     "/",
		MaxAge:   86400 * 365,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure: true,
	})
	return id, nil
}
