package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ActivityEntry logs a proxied request for audit and real-time monitoring
type ActivityEntry struct {
	ID         string    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	Method     string    `json:"method"`
	TargetURL  string    `json:"target_url"`
	Provider   string    `json:"provider"`
	KeyID      string    `json:"key_id"`
	StatusCode int       `json:"status_code"`
	DurationMs int64     `json:"duration_ms"`
	Retries    int       `json:"retries"`
	Error      string    `json:"error,omitempty"`
}

// ActivityLogger maintains an in-memory ring buffer of recent activity
type ActivityLogger struct {
	entries []*ActivityEntry
	maxSize int
	mutex   sync.RWMutex
}

func NewActivityLogger(maxSize int) *ActivityLogger {
	if maxSize <= 0 {
		maxSize = 100
	}
	return &ActivityLogger{
		entries: make([]*ActivityEntry, 0, maxSize),
		maxSize: maxSize,
	}
}

func (al *ActivityLogger) Log(entry *ActivityEntry) {
	al.mutex.Lock()
	defer al.mutex.Unlock()

	if len(al.entries) >= al.maxSize {
		// Drop oldest
		al.entries = al.entries[1:]
	}
	al.entries = append(al.entries, entry)
}

func (al *ActivityLogger) GetRecent() []*ActivityEntry {
	al.mutex.RLock()
	defer al.mutex.RUnlock()

	// Return reversed (newest first)
	n := len(al.entries)
	rev := make([]*ActivityEntry, n)
	for i, entry := range al.entries {
		rev[n-1-i] = entry
	}
	return rev
}

// APIHandler dispatches REST endpoints for the vault and pools
type APIHandler struct {
	vault     *Vault
	poolMgr   *PoolManager
	rules     *[]InjectionRule
	activity  *ActivityLogger
	startTime time.Time
}

func NewAPIHandler(v *Vault, pm *PoolManager, rules *[]InjectionRule, al *ActivityLogger) *APIHandler {
	return &APIHandler{
		vault:     v,
		poolMgr:   pm,
		rules:     rules,
		activity:  al,
		startTime: time.Now(),
	}
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// ServeHTTP routes the REST API endpoints under /api/vault/
func (h *APIHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/vault")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	switch {
	case path == "/status" && r.Method == http.MethodGet:
		h.handleStatus(w, r)
	case path == "/secrets" && r.Method == http.MethodGet:
		h.handleListSecrets(w, r)
	case path == "/secrets/reveal" && r.Method == http.MethodGet:
		h.handleRevealSecret(w, r)
	case path == "/secrets" && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		h.handleSaveSecret(w, r)
	case path == "/secrets" && r.Method == http.MethodDelete:
		h.handleDeleteSecret(w, r)
	case path == "/pools" && r.Method == http.MethodGet:
		h.handleListPools(w, r)
	case path == "/pools/add-key" && r.Method == http.MethodPost:
		h.handleAddPoolKey(w, r)
	case path == "/pools/configure" && r.Method == http.MethodPost:
		h.handleConfigurePool(w, r)
	case path == "/pools/reset-cooldown" && r.Method == http.MethodPost:
		h.handleResetCooldown(w, r)
	case path == "/rules" && r.Method == http.MethodGet:
		h.handleListRules(w, r)
	case path == "/activity" && r.Method == http.MethodGet:
		h.handleActivity(w, r)
	case path == "/test" && r.Method == http.MethodPost:
		h.handleTestProxy(w, r)
	default:
		writeError(w, http.StatusNotFound, "unknown API endpoint")
	}
}

func (h *APIHandler) handleStatus(w http.ResponseWriter, r *http.Request) {
	secrets := h.vault.ListSecrets(false)
	pools := h.poolMgr.ListPools()

	coolingCount := 0
	total429 := int64(0)
	totalSuccess := int64(0)

	for _, p := range pools {
		for _, k := range p.Keys {
			if k.CoolingDown {
				coolingCount++
			}
			total429 += k.RateLimit429Count
			totalSuccess += k.SuccessCount
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":          "healthy",
		"uptime_seconds":  int64(time.Since(h.startTime).Seconds()),
		"total_secrets":   len(secrets),
		"total_pools":     len(pools),
		"cooling_keys":    coolingCount,
		"total_429_hits":  total429,
		"total_success":   totalSuccess,
		"secrets_dir":     h.vault.secretsDir,
	})
}

func (h *APIHandler) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	secrets := h.vault.ListSecrets(false)
	writeJSON(w, http.StatusOK, secrets)
}

func (h *APIHandler) handleRevealSecret(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" {
		writeError(w, http.StatusBadRequest, "missing 'key' query parameter")
		return
	}

	val, ok := h.vault.GetSecret(key)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("secret '%s' not found", key))
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"key":   key,
		"value": val,
	})
}

type SaveSecretReq struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	Provider string `json:"provider"`
	Account  string `json:"account"`
	Notes    string `json:"notes"`
}

func (h *APIHandler) handleSaveSecret(w http.ResponseWriter, r *http.Request) {
	var req SaveSecretReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	if req.Key == "" || req.Value == "" {
		writeError(w, http.StatusBadRequest, "both 'key' and 'value' are required")
		return
	}

	if err := h.vault.SetSecret(req.Key, req.Value, req.Provider, req.Account, req.Notes); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Re-sync pools to immediately register any new LLM key
	h.poolMgr.SyncWithVault(h.vault)
	_ = h.poolMgr.SaveConfig()

	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "saved",
		"key":     req.Key,
		"masked":  MaskSecret(req.Value),
	})
}

func (h *APIHandler) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" {
		writeError(w, http.StatusBadRequest, "missing 'key' query parameter")
		return
	}

	if err := h.vault.DeleteSecret(key); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status": "deleted",
		"key":    key,
	})
}

func (h *APIHandler) handleListPools(w http.ResponseWriter, r *http.Request) {
	h.poolMgr.SyncWithVault(h.vault)
	pools := h.poolMgr.ListPools()
	writeJSON(w, http.StatusOK, pools)
}

type AddPoolKeyReq struct {
	Provider    string `json:"provider"`
	SecretRef   string `json:"secret_ref"`
	AccountName string `json:"account_name"`
	Priority    int    `json:"priority"`
}

func (h *APIHandler) handleAddPoolKey(w http.ResponseWriter, r *http.Request) {
	var req AddPoolKeyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	pool := h.poolMgr.GetPool(req.Provider)
	if pool == nil {
		writeError(w, http.StatusNotFound, "provider pool not found")
		return
	}

	if _, ok := h.vault.GetSecret(req.SecretRef); !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("secret '%s' does not exist in vault", req.SecretRef))
		return
	}

	pool.mutex.Lock()
	newKey := &KeyEntry{
		ID:          fmt.Sprintf("%s_%s_%d", pool.Provider, req.SecretRef, time.Now().Unix()),
		SecretRef:   req.SecretRef,
		AccountName: req.AccountName,
		Priority:    req.Priority,
	}
	pool.Keys = append(pool.Keys, newKey)
	pool.mutex.Unlock()

	_ = h.poolMgr.SaveConfig()

	writeJSON(w, http.StatusOK, newKey)
}

type ConfigurePoolReq struct {
	Provider    string `json:"provider"`
	Strategy    string `json:"strategy"`
	CooldownSec int    `json:"cooldown_sec"`
}

func (h *APIHandler) handleConfigurePool(w http.ResponseWriter, r *http.Request) {
	var req ConfigurePoolReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	pool := h.poolMgr.GetPool(req.Provider)
	if pool == nil {
		writeError(w, http.StatusNotFound, "provider pool not found")
		return
	}

	pool.mutex.Lock()
	if req.Strategy == "round_robin" || req.Strategy == "priority" {
		pool.Strategy = req.Strategy
	}
	if req.CooldownSec > 0 {
		pool.CooldownSec = req.CooldownSec
	}
	pool.mutex.Unlock()

	_ = h.poolMgr.SaveConfig()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"provider":     pool.Provider,
		"strategy":     pool.Strategy,
		"cooldown_sec": pool.CooldownSec,
	})
}

type ResetCooldownReq struct {
	Provider string `json:"provider"`
}

func (h *APIHandler) handleResetCooldown(w http.ResponseWriter, r *http.Request) {
	var req ResetCooldownReq
	_ = json.NewDecoder(r.Body).Decode(&req)

	if req.Provider == "" || req.Provider == "all" {
		h.poolMgr.ResetAllCooldowns()
		writeJSON(w, http.StatusOK, map[string]string{"status": "all cooldowns reset"})
		return
	}

	pool := h.poolMgr.GetPool(req.Provider)
	if pool == nil {
		writeError(w, http.StatusNotFound, "provider pool not found")
		return
	}

	pool.ResetCooldowns()
	writeJSON(w, http.StatusOK, map[string]string{"status": fmt.Sprintf("cooldowns reset for %s", req.Provider)})
}

func (h *APIHandler) handleListRules(w http.ResponseWriter, r *http.Request) {
	type RuleSummary struct {
		Name    string `json:"name"`
		Pattern string `json:"pattern"`
		Header  string `json:"header"`
		Type    string `json:"type"` // "pool" or "custom"
	}

	res := make([]RuleSummary, 0)

	// Add provider pools
	for _, p := range h.poolMgr.ListPools() {
		res = append(res, RuleSummary{
			Name:    p.DisplayName,
			Pattern: p.Pattern,
			Header:  p.Header,
			Type:    "pool",
		})
	}

	// Add config rules
	if h.rules != nil {
		for _, r := range *h.rules {
			res = append(res, RuleSummary{
				Name:    r.Name,
				Pattern: r.Pattern,
				Header:  r.Inject.Header,
				Type:    "custom",
			})
		}
	}

	writeJSON(w, http.StatusOK, res)
}

func (h *APIHandler) handleActivity(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.activity.GetRecent())
}

type TestProxyReq struct {
	URL string `json:"url"`
}

func (h *APIHandler) handleTestProxy(w http.ResponseWriter, r *http.Request) {
	var req TestProxyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.URL == "" {
		writeError(w, http.StatusBadRequest, "missing 'url' field")
		return
	}

	pool := h.poolMgr.FindPoolForURL(req.URL)
	if pool != nil {
		key, _, err := pool.GetNextKey(h.vault)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"matched":      true,
			"type":         "pool",
			"provider":     pool.Provider,
			"key_id":       key.ID,
			"account_name": key.AccountName,
			"secret_ref":   key.SecretRef,
			"header":       pool.Header,
		})
		return
	}

	// Check custom rules
	for _, rule := range *h.rules {
		if strings.Contains(req.URL, rule.Pattern) {
			val, err := rule.getValue()
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"matched":   true,
				"type":      "custom",
				"rule_name": rule.Name,
				"header":    rule.Inject.Header,
				"val_len":   len(val),
			})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"matched": false,
		"message": "No rule or pool matches target URL: " + req.URL,
	})
}
