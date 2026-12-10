package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

//go:embed web/admin.html
var adminHTML []byte

type InjectionRule struct {
	Name      string `json:"name"`
	Pattern   string `json:"pattern"`
	ConnectVia string `json:"connect_via,omitempty"` // Optional HTTP proxy URL for this rule (e.g. "http://host.docker.internal:19001")
	Inject    struct {
		Header string `json:"header"`

		// Pluggable store-based credentials
		StoreType     string `json:"store_type,omitempty"`     // "1password", "yaml", "vault"
		CredentialRef string `json:"credential_ref,omitempty"` // Store-specific reference
		ValueFormat   string `json:"value_format,omitempty"`   // Optional: "Bearer %s"
		CacheTTL      int    `json:"cache_ttl,omitempty"`      // Optional cache (0 = disabled)

		// Backward compatibility
		ValueCommand string `json:"value_command,omitempty"`
	} `json:"inject"`

	// Internal: store and cache (set during initialization)
	store CredentialStore
	cache *StoreCache
	vault *Vault
}

type StoreConfig struct {
	Type   string                 `json:"type"`   // "1password" or "yaml"
	Config map[string]interface{} `json:"config"` // Store-specific config
}

type Config struct {
	Listen     string          `json:"listen"`
	ListenUnix string          `json:"listen_unix,omitempty"` // Optional unix socket path
	Timeout    int             `json:"timeout"`
	Store      *StoreConfig    `json:"store,omitempty"`
	Rules      []InjectionRule `json:"rules"`
}

func (r *InjectionRule) getValue() (string, error) {
	// Check cache first
	if r.Inject.CacheTTL > 0 && r.cache != nil {
		cacheKey := r.cacheKey()
		if cached, ok := r.cache.Get(cacheKey); ok {
			log.Printf("[%s] Using cached credential", r.Name)
			return cached, nil
		}
	}

	var value string
	var err error

	// 1. Direct Vault lookup if reference exists
	if r.vault != nil && r.Inject.CredentialRef != "" {
		if val, ok := r.vault.GetSecret(r.Inject.CredentialRef); ok && val != "" {
			value = val
			if r.Inject.ValueFormat != "" {
				value = fmt.Sprintf(r.Inject.ValueFormat, value)
			}
			return value, nil
		}
	}

	// 2. Custom Store or Legacy ValueCommand
	if r.Inject.ValueCommand != "" {
		value, err = r.legacyGetValue()
	} else if r.store != nil {
		log.Printf("[%s] Fetching credential from %s store", r.Name, r.store.Type())
		value, err = r.store.Get(r.Inject.CredentialRef)
		if err == nil && r.Inject.ValueFormat != "" {
			value = fmt.Sprintf(r.Inject.ValueFormat, value)
		}
	} else {
		return "", fmt.Errorf("no store configured for rule: %s", r.Name)
	}

	if err != nil {
		return "", err
	}

	if err := r.validateCredential(value); err != nil {
		return "", err
	}

	if r.Inject.CacheTTL > 0 && r.cache != nil {
		r.cache.Set(r.cacheKey(), value, r.Inject.CacheTTL)
		log.Printf("[%s] Credential cached for %ds", r.Name, r.Inject.CacheTTL)
	}

	return value, nil
}

func (r *InjectionRule) cacheKey() string {
	if r.Inject.ValueCommand != "" {
		return fmt.Sprintf("legacy:%s", r.Name)
	}
	return fmt.Sprintf("%s:%s", r.Inject.StoreType, r.Inject.CredentialRef)
}

func (r *InjectionRule) validateCredential(value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return fmt.Errorf("credential is empty")
	}
	if trimmed == "Basic Og==" {
		return fmt.Errorf("credential is garbage (Basic Og== = empty:empty)")
	}
	if strings.HasPrefix(trimmed, "Basic ") && len(trimmed) < 12 {
		return fmt.Errorf("credential suspiciously short (%d chars)", len(trimmed))
	}
	return nil
}

func (r *InjectionRule) legacyGetValue() (string, error) {
	cmd := exec.Command("sh", "-c", r.Inject.ValueCommand)

	env := os.Environ()
	sshAuthSock := os.Getenv("SSH_AUTH_SOCK")
	if sshAuthSock == "" {
		homeDir := os.Getenv("HOME")
		if homeDir != "" {
			sshAuthSock = homeDir + "/.1password/agent.sock"
		}
	}

	var cleanEnv []string
	for _, e := range env {
		if !strings.HasPrefix(e, "SSH_AUTH_SOCK=") {
			cleanEnv = append(cleanEnv, e)
		}
	}
	cleanEnv = append(cleanEnv, "SSH_AUTH_SOCK="+sshAuthSock)
	cleanEnv = append(cleanEnv, "OP_BIOMETRIC_UNLOCK_ENABLED=true")
	cmd.Env = cleanEnv

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		return "", fmt.Errorf("command failed: %w: %s", err, stderr.String())
	}

	return stdout.String(), nil
}

func main() {
	configFile := "/config/config.json"
	if len(os.Args) > 1 && os.Args[1] != "" {
		configFile = os.Args[1]
	}

	// 1. Initialize Secrets Vault & Pool Manager
	vault := NewVault("", "")
	poolMgr := NewPoolManager("")
	poolMgr.SyncWithVault(vault)
	activityLogger := NewActivityLogger(200)

	// 2. Load Configuration
	var config Config
	if data, err := os.ReadFile(configFile); err == nil {
		if err := json.Unmarshal(data, &config); err != nil {
			log.Printf("[config] Warning: Failed to parse config %s: %v", configFile, err)
		} else {
			log.Printf("[config] Loaded %d injection rules from %s", len(config.Rules), configFile)
		}
	} else {
		log.Printf("[config] Config file not found at %s (using defaults)", configFile)
		config.Listen = "0.0.0.0:8847"
		config.ListenUnix = "/run/cred-butler/cred-butler.sock"
	}

	if config.Listen == "" {
		config.Listen = "0.0.0.0:8847"
	}

	// Initialize global store if configured
	var defaultStore CredentialStore
	if config.Store != nil {
		store, err := CreateStore(config.Store.Type, config.Store.Config)
		if err != nil {
			log.Fatalf("Failed to create global store: %v", err)
		}
		defaultStore = store
		log.Printf("Initialized global store: %s", store.Type())
	}

	// Initialize stores for each rule
	for i := range config.Rules {
		rule := &config.Rules[i]
		rule.vault = vault

		if rule.Inject.ValueCommand != "" {
			cacheStatus := "disabled"
			if rule.Inject.CacheTTL > 0 {
				rule.cache = NewStoreCache()
				cacheStatus = fmt.Sprintf("%ds", rule.Inject.CacheTTL)
			}
			log.Printf("  - %s: %s -> %s header (legacy mode, cache: %s)", rule.Name, rule.Pattern, rule.Inject.Header, cacheStatus)
			continue
		}

		var store CredentialStore
		if rule.Inject.StoreType != "" {
			var err error
			store, err = CreateStore(rule.Inject.StoreType, nil)
			if err != nil {
				log.Fatalf("Failed to create store for rule %s: %v", rule.Name, err)
			}
		} else if defaultStore != nil {
			store = defaultStore
		}

		rule.store = store
		rule.cache = NewStoreCache()

		cacheStatus := "disabled"
		if rule.Inject.CacheTTL > 0 {
			cacheStatus = fmt.Sprintf("%ds", rule.Inject.CacheTTL)
		}
		typeName := "vault"
		if store != nil {
			typeName = store.Type()
		}
		log.Printf("  - %s: %s -> %s header [%s store, cache: %s]",
			rule.Name, rule.Pattern, rule.Inject.Header, typeName, cacheStatus)
	}

	timeout := time.Duration(config.Timeout) * time.Second
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	apiHandler := NewAPIHandler(vault, poolMgr, &config.Rules, activityLogger)

	// Main HTTP Handler
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// 1. Health check
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("OK\n"))
			return
		}

		// 2. Admin UI
		if r.URL.Path == "/" || r.URL.Path == "/admin" || r.URL.Path == "/admin/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			w.Write(adminHTML)
			return
		}

		// 3. REST API endpoints
		if strings.HasPrefix(r.URL.Path, "/api/vault") {
			apiHandler.ServeHTTP(w, r)
			return
		}

		// 4. Debug endpoints (legacy compatibility)
		if strings.HasPrefix(r.URL.Path, "/debug/") {
			if r.URL.Path == "/debug/credential" {
				ruleName := r.URL.Query().Get("rule")
				for i := range config.Rules {
					if config.Rules[i].Name == ruleName || (ruleName == "" && i == 0) {
						rule := &config.Rules[i]
						w.Header().Set("Content-Type", "text/plain")
						fmt.Fprintf(w, "rule: %s\n", rule.Name)
						fmt.Fprintf(w, "pattern: %s\n", rule.Pattern)
						value, err := rule.getValue()
						if err != nil {
							fmt.Fprintf(w, "error: %v\n", err)
						} else {
							fmt.Fprintf(w, "value_len: %d\n", len(value))
							previewLen := 20
							if len(value) < previewLen {
								previewLen = len(value)
							}
							fmt.Fprintf(w, "value_preview: %s...\n", value[:previewLen])
						}
						return
					}
				}
				http.Error(w, "no matching rule", http.StatusNotFound)
				return
			}
		}

		// 5. Target URL Proxying (/https://* or /http://*)
		targetURL := strings.TrimPrefix(r.RequestURI, "/")

		// Handle cases where path normalizing stripped a slash
		if strings.HasPrefix(targetURL, "https:/") && !strings.HasPrefix(targetURL, "https://") {
			targetURL = strings.Replace(targetURL, "https:/", "https://", 1)
		}
		if strings.HasPrefix(targetURL, "http:/") && !strings.HasPrefix(targetURL, "http://") {
			targetURL = strings.Replace(targetURL, "http:/", "http://", 1)
		}

		if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
			var usageHint string
			if config.ListenUnix != "" {
				usageHint = fmt.Sprintf("curl --unix-socket %s http://localhost/https://api.example.com/path", config.ListenUnix)
			} else {
				port := strings.Split(config.Listen, ":")[len(strings.Split(config.Listen, ":"))-1]
				usageHint = fmt.Sprintf("http://localhost:%s/https://api.example.com/path", port)
			}
			http.Error(w, "Cred-Butler Usage: "+usageHint+"\nAdmin UI: http://localhost:8847/admin", http.StatusBadRequest)
			return
		}

		// Read request body into memory so we can retry on 429 failover
		var reqBodyBytes []byte
		if r.Body != nil {
			var err error
			reqBodyBytes, err = io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "Failed to read request body: "+err.Error(), http.StatusBadRequest)
				return
			}
			_ = r.Body.Close()
		}

		// A. Check if URL matches a Provider Pool (Groq, DeepSeek, Gemini, Cerebras, etc.)
		pool := poolMgr.FindPoolForURL(targetURL)
		if pool != nil {
			maxRetries := len(pool.Keys)
			if maxRetries < 1 {
				maxRetries = 1
			}

			var lastResp *http.Response
			var lastKey *KeyEntry
			var lastErr error
			retryCount := 0

			for attempt := 0; attempt < maxRetries; attempt++ {
				key, secretVal, err := pool.GetNextKey(vault)
				if err != nil {
					lastErr = err
					break
				}
				lastKey = key

				req, err := http.NewRequest(r.Method, targetURL, bytes.NewReader(reqBodyBytes))
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}

				// Copy headers
				for k, v := range r.Header {
					if k != "Host" {
						req.Header[k] = v
					}
				}

				// Inject Credential
				headerVal := secretVal
				if pool.Format != "" {
					headerVal = fmt.Sprintf(pool.Format, secretVal)
				}
				req.Header.Set(pool.Header, strings.TrimSpace(headerVal))

				client := &http.Client{Timeout: timeout}
				resp, err := client.Do(req)
				if err != nil {
					lastErr = err
					pool.ReportResult(key.ID, 502, err.Error())
					break
				}

				// Check for HTTP 429 (Rate Limit) -> Cool down and Failover!
				if resp.StatusCode == 429 && len(pool.Keys) > 1 && attempt < maxRetries-1 {
					resp.Body.Close()
					pool.ReportResult(key.ID, 429, "Rate limited")
					retryCount++
					log.Printf("[%s] Rate limit 429 hit on %s. Retrying with next available key in pool...", pool.Provider, key.ID)
					continue
				}

				// Success or non-429 error
				pool.ReportResult(key.ID, resp.StatusCode, "")
				lastResp = resp
				break
			}

			if lastResp == nil {
				errMsg := "All provider keys unavailable or rate-limited"
				if lastErr != nil {
					errMsg = lastErr.Error()
				}
				activityLogger.Log(&ActivityEntry{
					ID:         fmt.Sprintf("req-%d", time.Now().UnixNano()),
					Timestamp:  time.Now(),
					Method:     r.Method,
					TargetURL:  targetURL,
					Provider:   pool.Provider,
					StatusCode: http.StatusTooManyRequests,
					DurationMs: time.Since(start).Milliseconds(),
					Retries:    retryCount,
					Error:      errMsg,
				})
				http.Error(w, fmt.Sprintf("Cred-Butler: %s", errMsg), http.StatusTooManyRequests)
				return
			}
			defer lastResp.Body.Close()

			for k, v := range lastResp.Header {
				w.Header()[k] = v
			}
			w.WriteHeader(lastResp.StatusCode)
			io.Copy(w, lastResp.Body)

			keyID := ""
			if lastKey != nil {
				keyID = lastKey.AccountName
			}
			activityLogger.Log(&ActivityEntry{
				ID:         fmt.Sprintf("req-%d", time.Now().UnixNano()),
				Timestamp:  time.Now(),
				Method:     r.Method,
				TargetURL:  targetURL,
				Provider:   pool.Provider,
				KeyID:      keyID,
				StatusCode: lastResp.StatusCode,
				DurationMs: time.Since(start).Milliseconds(),
				Retries:    retryCount,
			})
			return
		}

		// B. Match against custom/legacy config rules (GitHub, Jira, etc.)
		var matchedRule *InjectionRule
		for i := range config.Rules {
			if strings.Contains(targetURL, config.Rules[i].Pattern) {
				matchedRule = &config.Rules[i]
				break
			}
		}

		if matchedRule == nil {
			http.Error(w, fmt.Sprintf("No credential rule or pool matches: %s", targetURL), http.StatusBadRequest)
			return
		}

		log.Printf("[%s] %s %s", matchedRule.Name, r.Method, targetURL)

		value, err := matchedRule.getValue()
		if err != nil {
			log.Printf("[%s] ERROR: %v", matchedRule.Name, err)
			http.Error(w, "Credential injection failed: "+err.Error(), http.StatusInternalServerError)
			return
		}

		req, err := http.NewRequest(r.Method, targetURL, bytes.NewReader(reqBodyBytes))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		for k, v := range r.Header {
			if k != "Host" {
				req.Header[k] = v
			}
		}

		cleanValue := strings.TrimSpace(value)
		cleanValue = strings.ReplaceAll(cleanValue, "\n", "")
		cleanValue = strings.ReplaceAll(cleanValue, "\r", "")
		req.Header.Set(matchedRule.Inject.Header, cleanValue)

		var transport *http.Transport
		if matchedRule.ConnectVia != "" {
			proxyURL, parseErr := url.Parse(matchedRule.ConnectVia)
			if parseErr != nil {
				log.Printf("[%s] Invalid connect_via URL %q: %v", matchedRule.Name, matchedRule.ConnectVia, parseErr)
				http.Error(w, "Invalid connect_via configuration", http.StatusInternalServerError)
				return
			}
			transport = &http.Transport{Proxy: http.ProxyURL(proxyURL)}
			log.Printf("[%s] Routing via %s", matchedRule.Name, matchedRule.ConnectVia)
		}
		client := &http.Client{Timeout: timeout}
		if transport != nil {
			client.Transport = transport
		}
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("[%s] Request failed: %v", matchedRule.Name, err)
			activityLogger.Log(&ActivityEntry{
				ID:         fmt.Sprintf("req-%d", time.Now().UnixNano()),
				Timestamp:  time.Now(),
				Method:     r.Method,
				TargetURL:  targetURL,
				Provider:   matchedRule.Name,
				StatusCode: http.StatusBadGateway,
				DurationMs: time.Since(start).Milliseconds(),
				Error:      err.Error(),
			})
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)

		activityLogger.Log(&ActivityEntry{
			ID:         fmt.Sprintf("req-%d", time.Now().UnixNano()),
			Timestamp:  time.Now(),
			Method:     r.Method,
			TargetURL:  targetURL,
			Provider:   matchedRule.Name,
			StatusCode: resp.StatusCode,
			DurationMs: time.Since(start).Milliseconds(),
		})
	})

	server := &http.Server{
		Addr:    config.Listen,
		Handler: handler,
	}

	log.Printf("🎩 Cred-Butler Vault starting on %s", config.Listen)
	log.Printf("🌐 Admin Dashboard: http://localhost:8847/admin")

	if config.ListenUnix != "" {
		os.Remove(config.ListenUnix)
		unixListener, err := net.Listen("unix", config.ListenUnix)
		if err != nil {
			log.Printf("Warning: Failed to listen on unix socket %s: %v", config.ListenUnix, err)
		} else {
			log.Printf("🔌 Also listening on unix socket %s", config.ListenUnix)
			go func() {
				_ = server.Serve(unixListener)
			}()
		}
	}

	log.Fatal(server.ListenAndServe())
}
