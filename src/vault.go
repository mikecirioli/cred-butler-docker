package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// SecretItem represents a managed secret in the vault
type SecretItem struct {
	Key         string    `json:"key"`
	Value       string    `json:"value,omitempty"` // Omitted in normal JSON responses unless explicitly revealed
	MaskedValue string    `json:"masked_value"`
	Source      string    `json:"source"`   // "file", "vault_json", "env"
	Provider    string    `json:"provider"` // "groq", "deepseek", "gemini", "cerebras", "mistral", "openrouter", "github", etc.
	Account     string    `json:"account"`  // e.g. "Primary", "Account #2 (free tier)"
	Notes       string    `json:"notes"`    // e.g. "30 RPM limit, free account"
	UpdatedAt   time.Time `json:"updated_at"`
}

// VaultMeta stores extra metadata (labels, notes, accounts) not stored in plain flat files
type VaultMeta struct {
	Accounts map[string]string `json:"accounts"` // key -> account label
	Notes    map[string]string `json:"notes"`    // key -> user notes
}

// Vault manages the secrets repository
type Vault struct {
	secretsDir string
	metaFile   string
	items      map[string]*SecretItem
	meta       VaultMeta
	lastMod    time.Time
	mutex      sync.RWMutex
}

// NewVault initializes a vault with automatic discovery
func NewVault(secretsDir, metaFile string) *Vault {
	if secretsDir == "" {
		secretsDir = os.Getenv("SECRETS_DIR")
		if secretsDir == "" {
			if _, err := os.Stat("/secrets"); err == nil {
				secretsDir = "/secrets"
			} else {
				home, _ := os.UserHomeDir()
				secretsDir = filepath.Join(home, ".secrets")
			}
		}
	}

	if metaFile == "" {
		metaFile = filepath.Join(secretsDir, ".vault_meta.json")
		// If secretsDir might be read-only, fallback to ~/.cred-butler or /tmp
		if _, err := os.Stat(secretsDir); err == nil {
			testFile := filepath.Join(secretsDir, ".write_test")
			if err := os.WriteFile(testFile, []byte(""), 0600); err != nil {
				// Read only directory, store meta in ~/.cred-butler or /opt/cred-butler
				home, _ := os.UserHomeDir()
				cbDir := filepath.Join(home, ".cred-butler")
				os.MkdirAll(cbDir, 0755)
				metaFile = filepath.Join(cbDir, "vault_meta.json")
			} else {
				os.Remove(testFile)
			}
		}
	}

	v := &Vault{
		secretsDir: secretsDir,
		metaFile:   metaFile,
		items:      make(map[string]*SecretItem),
		meta: VaultMeta{
			Accounts: make(map[string]string),
			Notes:    make(map[string]string),
		},
	}

	v.loadMeta()
	v.reload()

	// Start background watcher for directory changes
	go v.watchDir()

	return v
}

// MaskSecret returns a safe display string for a secret token
func MaskSecret(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return "(empty)"
	}
	n := len(val)
	if n <= 8 {
		return "••••••••"
	}
	if n <= 16 {
		return val[:2] + "••••••••" + val[n-2:]
	}
	return val[:4] + "••••••••" + val[n-4:]
}

// DetectProvider detects the provider family based on secret key naming conventions
func DetectProvider(key string) string {
	k := strings.ToUpper(key)
	switch {
	case strings.Contains(k, "GROQ"):
		return "groq"
	case strings.Contains(k, "DEEPSEEK"):
		return "deepseek"
	case strings.Contains(k, "GEMINI") || strings.Contains(k, "GOOGLE_AI") || strings.Contains(k, "GOOGLE_GENAI"):
		return "gemini"
	case strings.Contains(k, "CEREBRAS"):
		return "cerebras"
	case strings.Contains(k, "MISTRAL") || strings.Contains(k, "CODESTRAL"):
		return "mistral"
	case strings.Contains(k, "OPENROUTER"):
		return "openrouter"
	case strings.Contains(k, "GITHUB"):
		return "github"
	case strings.Contains(k, "JIRA") || strings.Contains(k, "CONFLUENCE") || strings.Contains(k, "ATLASSIAN"):
		return "jira"
	case strings.Contains(k, "SLACK"):
		return "slack"
	case strings.Contains(k, "JENKINS") || strings.Contains(k, "DOGFOOD") || strings.Contains(k, "GAUNTLET"):
		return "jenkins"
	case strings.Contains(k, "DOCKER"):
		return "docker"
	case strings.Contains(k, "OLLAMA"):
		return "ollama"
	default:
		return "custom"
	}
}

func (v *Vault) loadMeta() {
	if data, err := os.ReadFile(v.metaFile); err == nil {
		var meta VaultMeta
		if json.Unmarshal(data, &meta) == nil {
			if meta.Accounts != nil {
				v.meta.Accounts = meta.Accounts
			}
			if meta.Notes != nil {
				v.meta.Notes = meta.Notes
			}
		}
	}
}

func (v *Vault) saveMeta() error {
	data, err := json.MarshalIndent(v.meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(v.metaFile, data, 0600)
}

// Reload reads all secrets from disk
func (v *Vault) reload() {
	v.mutex.Lock()
	defer v.mutex.Unlock()

	entries, err := os.ReadDir(v.secretsDir)
	if err != nil {
		log.Printf("[vault] Warning: cannot read secrets dir %s: %v", v.secretsDir, err)
		return
	}

	newItems := make(map[string]*SecretItem)
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}

		key := entry.Name()
		filePath := filepath.Join(v.secretsDir, key)
		content, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}

		info, _ := entry.Info()
		modTime := time.Now()
		if info != nil {
			modTime = info.ModTime()
		}

		val := strings.TrimSpace(string(content))
		provider := DetectProvider(key)
		account := v.meta.Accounts[key]
		if account == "" {
			account = "Default"
		}
		notes := v.meta.Notes[key]

		newItems[key] = &SecretItem{
			Key:         key,
			Value:       val,
			MaskedValue: MaskSecret(val),
			Source:      "file",
			Provider:    provider,
			Account:     account,
			Notes:       notes,
			UpdatedAt:   modTime,
		}
	}

	v.items = newItems
	log.Printf("[vault] Loaded %d secrets from %s", len(newItems), v.secretsDir)
}

// watchDir checks for changes in the secrets directory periodically
func (v *Vault) watchDir() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		info, err := os.Stat(v.secretsDir)
		if err == nil {
			if info.ModTime().After(v.lastMod) {
				v.lastMod = info.ModTime()
				v.reload()
			}
		}
	}
}

// GetSecret retrieves a secret value by key
func (v *Vault) GetSecret(key string) (string, bool) {
	v.mutex.RLock()
	defer v.mutex.RUnlock()

	item, ok := v.items[key]
	if !ok {
		// Fallback to environment variable if present
		if envVal := os.Getenv(key); envVal != "" {
			return envVal, true
		}
		return "", false
	}
	return item.Value, true
}

// ListSecrets returns a list of secret items (masked unless reveal=true)
func (v *Vault) ListSecrets(reveal bool) []*SecretItem {
	v.mutex.RLock()
	defer v.mutex.RUnlock()

	result := make([]*SecretItem, 0, len(v.items))
	for _, item := range v.items {
		copyItem := *item
		if !reveal {
			copyItem.Value = ""
		}
		result = append(result, &copyItem)
	}
	return result
}

// SetSecret adds or updates a secret
func (v *Vault) SetSecret(key, value, provider, account, notes string) error {
	key = strings.TrimSpace(key)
	value = strings.TrimSpace(value)
	if key == "" {
		return fmt.Errorf("secret key name cannot be empty")
	}

	// Validate key identifier (letters, numbers, underscore, hyphen)
	for _, ch := range key {
		if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
			return fmt.Errorf("invalid characters in key name: %s", key)
		}
	}

	filePath := filepath.Join(v.secretsDir, key)
	if err := os.WriteFile(filePath, []byte(value), 0600); err != nil {
		return fmt.Errorf("failed to write secret file %s: %w", filePath, err)
	}

	v.mutex.Lock()
	defer v.mutex.Unlock()

	if provider == "" {
		provider = DetectProvider(key)
	}
	if account == "" {
		account = "Default"
	}

	v.meta.Accounts[key] = account
	v.meta.Notes[key] = notes
	_ = v.saveMeta()

	v.items[key] = &SecretItem{
		Key:         key,
		Value:       value,
		MaskedValue: MaskSecret(value),
		Source:      "file",
		Provider:    provider,
		Account:     account,
		Notes:       notes,
		UpdatedAt:   time.Now(),
	}

	return nil
}

// DeleteSecret removes a secret from disk and memory
func (v *Vault) DeleteSecret(key string) error {
	v.mutex.Lock()
	defer v.mutex.Unlock()

	filePath := filepath.Join(v.secretsDir, key)
	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove secret file %s: %w", filePath, err)
	}

	delete(v.items, key)
	delete(v.meta.Accounts, key)
	delete(v.meta.Notes, key)
	_ = v.saveMeta()

	return nil
}

// UpdateMetadata updates user account label or notes for an existing secret
func (v *Vault) UpdateMetadata(key, account, notes string) error {
	v.mutex.Lock()
	defer v.mutex.Unlock()

	item, ok := v.items[key]
	if !ok {
		return fmt.Errorf("secret %s not found", key)
	}

	if account != "" {
		item.Account = account
		v.meta.Accounts[key] = account
	}
	if notes != "" {
		item.Notes = notes
		v.meta.Notes[key] = notes
	}

	return v.saveMeta()
}
