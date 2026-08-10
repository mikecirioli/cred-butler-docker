package main

import (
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

type InjectionRule struct {
	Name      string `json:"name"`
	Pattern   string `json:"pattern"`
	ConnectVia string `json:"connect_via,omitempty"` // Optional HTTP proxy URL for this rule (e.g. "http://host.docker.internal:19001")
	Inject    struct {
		Header string `json:"header"`

		// NEW: Pluggable store-based credentials
		StoreType     string `json:"store_type,omitempty"`     // "1password" or "yaml"
		CredentialRef string `json:"credential_ref,omitempty"` // Store-specific reference
		ValueFormat   string `json:"value_format,omitempty"`   // Optional: "Bearer %s"
		CacheTTL      int    `json:"cache_ttl,omitempty"`      // Optional cache (0 = disabled)

		// DEPRECATED: Backward compatibility
		ValueCommand string `json:"value_command,omitempty"`
	} `json:"inject"`

	// Internal: store and cache (set during initialization)
	store CredentialStore
	cache *StoreCache
}

type StoreConfig struct {
	Type   string                 `json:"type"`   // "1password" or "yaml"
	Config map[string]interface{} `json:"config"` // Store-specific config
}

type Config struct {
	Listen     string          `json:"listen"`
	ListenUnix string          `json:"listen_unix,omitempty"` // Optional unix socket path (e.g. /tmp/cred-butler.sock)
	Timeout    int             `json:"timeout"`
	Store      *StoreConfig    `json:"store,omitempty"`
	Rules      []InjectionRule `json:"rules"`
}

func (r *InjectionRule) getValue() (string, error) {
	// Check cache first (works for both legacy and store-based paths)
	if r.Inject.CacheTTL > 0 && r.cache != nil {
		cacheKey := r.cacheKey()
		if cached, ok := r.cache.Get(cacheKey); ok {
			log.Printf("[%s] Using cached credential", r.Name)
			return cached, nil
		}
	}

	var value string
	var err error

	if r.Inject.ValueCommand != "" {
		// Backward compatibility: use legacy value_command
		log.Printf("[%s] WARNING: Using deprecated value_command (consider migrating to store_type)", r.Name)
		value, err = r.legacyGetValue()
	} else if r.store != nil {
		// New store-based retrieval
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

	// Validate credential isn't garbage (catches silent op read failures)
	if err := r.validateCredential(value); err != nil {
		return "", err
	}

	// Cache the value if caching enabled
	if r.Inject.CacheTTL > 0 && r.cache != nil {
		r.cache.Set(r.cacheKey(), value, r.Inject.CacheTTL)
		log.Printf("[%s] Credential cached for %ds", r.Name, r.Inject.CacheTTL)
	}

	return value, nil
}

// cacheKey returns a stable cache key for this rule
func (r *InjectionRule) cacheKey() string {
	if r.Inject.ValueCommand != "" {
		return fmt.Sprintf("legacy:%s", r.Name)
	}
	return fmt.Sprintf("%s:%s", r.Inject.StoreType, r.Inject.CredentialRef)
}

// validateCredential checks for known garbage values from silent failures.
// When op read fails inside a $() subshell, the shell still exits 0 and
// produces empty/garbage credentials (e.g., "Basic Og==" = base64 of ":").
func (r *InjectionRule) validateCredential(value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return fmt.Errorf("credential is empty (value_command produced no output)")
	}
	// "Basic Og==" is base64(":") - means both username and password were empty
	if trimmed == "Basic Og==" {
		return fmt.Errorf("credential is garbage (Basic Og== = empty:empty) - op read likely failed silently inside subshell")
	}
	// Basic auth with only a colon means one side failed
	if strings.HasPrefix(trimmed, "Basic ") && len(trimmed) < 12 {
		return fmt.Errorf("credential suspiciously short (%d chars) - possible partial op read failure", len(trimmed))
	}
	return nil
}

// legacyGetValue implements the old shell command execution behavior
func (r *InjectionRule) legacyGetValue() (string, error) {
	cmd := exec.Command("sh", "-c", r.Inject.ValueCommand)

	// Ensure 1Password socket is used (not GPG agent)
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

	log.Printf("Loading config from %s", configFile)
	data, err := os.ReadFile(configFile)
	if err != nil {
		log.Fatalf("Failed to read config: %v", err)
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		log.Fatalf("Failed to parse config: %v", err)
	}

	log.Printf("Loaded %d injection rules", len(config.Rules))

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

		// Legacy value_command: still initialize cache if cache_ttl > 0
		if rule.Inject.ValueCommand != "" {
			cacheStatus := "disabled"
			if rule.Inject.CacheTTL > 0 {
				rule.cache = NewStoreCache()
				cacheStatus = fmt.Sprintf("%ds", rule.Inject.CacheTTL)
			}
			log.Printf("  - %s: %s -> %s header (legacy mode, cache: %s)", rule.Name, rule.Pattern, rule.Inject.Header, cacheStatus)
			continue
		}

		// Use rule-specific store or fall back to default
		var store CredentialStore
		if rule.Inject.StoreType != "" {
			var err error
			store, err = CreateStore(rule.Inject.StoreType, nil)
			if err != nil {
				log.Fatalf("Failed to create store for rule %s: %v", rule.Name, err)
			}
		} else if defaultStore != nil {
			store = defaultStore
		} else {
			log.Fatalf("Rule %s has no store_type and no global store configured", rule.Name)
		}

		rule.store = store
		rule.cache = NewStoreCache()

		cacheStatus := "disabled"
		if rule.Inject.CacheTTL > 0 {
			cacheStatus = fmt.Sprintf("%ds", rule.Inject.CacheTTL)
		}
		log.Printf("  - %s: %s -> %s header [%s store, cache: %s]",
			rule.Name, rule.Pattern, rule.Inject.Header, store.Type(), cacheStatus)
	}

	timeout := time.Duration(config.Timeout) * time.Second
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("OK\n"))
			return
		}

		// Debug endpoint: run op read directly and show results
		if r.URL.Path == "/debug/op-read" {
			ref := r.URL.Query().Get("ref")
			if ref == "" {
				ref = "op://Employee/dev-credentials/JIRA_USERNAME"
			}
			cmd := exec.Command("op", "read", ref)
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
			var dStdout, dStderr strings.Builder
			cmd.Stdout = &dStdout
			cmd.Stderr = &dStderr
			err := cmd.Run()
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "ref: %s\n", ref)
			fmt.Fprintf(w, "error: %v\n", err)
			fmt.Fprintf(w, "stdout_len: %d\n", dStdout.Len())
			fmt.Fprintf(w, "stderr: %s\n", strings.TrimSpace(dStderr.String()))
			if dStdout.Len() > 0 {
				fmt.Fprintf(w, "stdout_preview: %s...\n", dStdout.String()[:min(10, dStdout.Len())])
			}
			return
		}

		// Debug endpoint: test shell variations
		if r.URL.Path == "/debug/shell-test" {
			w.Header().Set("Content-Type", "text/plain")
			tests := []struct {
				name string
				args []string
			}{
				{"op direct", []string{"op", "read", "op://Employee/dev-credentials/JIRA_USERNAME"}},
				{"sh -c op read", []string{"sh", "-c", "op read 'op://Employee/dev-credentials/JIRA_USERNAME'"}},
				{"sh -c $() subshell", []string{"sh", "-c", `echo "$(op read 'op://Employee/dev-credentials/JIRA_USERNAME')"`}},
				{"bash -c op read", []string{"bash", "-c", "op read 'op://Employee/dev-credentials/JIRA_USERNAME'"}},
				{"bash -c $() subshell", []string{"bash", "-c", `echo "$(op read 'op://Employee/dev-credentials/JIRA_USERNAME')"`}},
				{"sh -c no subshell pipe", []string{"sh", "-c", "op read 'op://Employee/dev-credentials/JIRA_USERNAME' | cat"}},
			}
			for _, t := range tests {
				cmd := exec.Command(t.args[0], t.args[1:]...)
				// No env manipulation - inherit directly
				var stdout, stderr strings.Builder
				cmd.Stdout = &stdout
				cmd.Stderr = &stderr
				err := cmd.Run()
				status := "OK"
				if err != nil {
					status = fmt.Sprintf("ERR: %v", err)
				}
				fmt.Fprintf(w, "%-30s stdout=%3d stderr=%3d %s\n", t.name, stdout.Len(), stderr.Len(), status)
				if stderr.Len() > 0 {
					fmt.Fprintf(w, "  stderr: %s\n", strings.TrimSpace(stderr.String()))
				}
			}
			return
		}

		// Debug endpoint: run the full value_command and show results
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
						fmt.Fprintf(w, "value_preview: %s...\n", value[:min(20, len(value))])
					}
					return
				}
			}
			http.Error(w, "no matching rule", http.StatusNotFound)
			return
		}

		// Use raw request URI to preserve double slashes in https://
		targetURL := strings.TrimPrefix(r.RequestURI, "/")

		// Handle the case where path normalizing removed a slash from https://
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
			http.Error(w, "Usage: "+usageHint, http.StatusBadRequest)
			return
		}

		var matchedRule *InjectionRule
		for i := range config.Rules {
			if strings.Contains(targetURL, config.Rules[i].Pattern) {
				matchedRule = &config.Rules[i]
				break
			}
		}

		if matchedRule == nil {
			http.Error(w, fmt.Sprintf("No credential rule matches: %s", targetURL), http.StatusBadRequest)
			return
		}

		log.Printf("[%s] %s %s", matchedRule.Name, r.Method, targetURL)

		value, err := matchedRule.getValue()
		if err != nil {
			log.Printf("[%s] ERROR: %v", matchedRule.Name, err)
			http.Error(w, "Credential injection failed", http.StatusInternalServerError)
			return
		}

		req, err := http.NewRequest(r.Method, targetURL, r.Body)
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
		client := &http.Client{Timeout: timeout, Transport: transport}
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("[%s] Request failed: %v", matchedRule.Name, err)
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)

		log.Printf("[%s] %d response", matchedRule.Name, resp.StatusCode)
	})

	server := &http.Server{
		Addr:    config.Listen,
		Handler: handler,
	}

	log.Printf("🎩 cred-butler starting on %s", config.Listen)
	port := strings.Split(config.Listen, ":")[len(strings.Split(config.Listen, ":"))-1]
	log.Printf("💡 Usage: curl http://localhost:%s/https://api.example.com/path", port)

	if config.ListenUnix != "" {
		os.Remove(config.ListenUnix)
		unixListener, err := net.Listen("unix", config.ListenUnix)
		if err != nil {
			log.Fatalf("Failed to listen on unix socket %s: %v", config.ListenUnix, err)
		}
		log.Printf("🔌 Also listening on unix socket %s", config.ListenUnix)
		log.Printf("💡 Usage: curl --unix-socket %s http://localhost/https://api.example.com/path", config.ListenUnix)
		go func() {
			log.Fatal(server.Serve(unixListener))
		}()
	}

	log.Fatal(server.ListenAndServe())
}
