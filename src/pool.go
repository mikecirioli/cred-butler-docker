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

// KeyEntry represents an account key within a provider pool
type KeyEntry struct {
	ID                string    `json:"id"`
	SecretRef         string    `json:"secret_ref"`
	AccountName       string    `json:"account_name"`
	Priority          int       `json:"priority"` // 1 = highest priority
	CoolingDown       bool      `json:"cooling_down"`
	CooldownUntil     time.Time `json:"cooldown_until"`
	CooldownRemaining int       `json:"cooldown_remaining_sec"`
	SuccessCount      int64     `json:"success_count"`
	RateLimit429Count int64     `json:"rate_limit_429_count"`
	LastUsedAt        time.Time `json:"last_used_at"`
	LastError         string    `json:"last_error,omitempty"`
}

// ProviderPool represents a pool of accounts for a specific LLM / API provider
type ProviderPool struct {
	Provider    string      `json:"provider"` // e.g. "groq", "deepseek", "gemini"
	DisplayName string      `json:"display_name"`
	Pattern     string      `json:"pattern"` // e.g. "api.groq.com"
	Header      string      `json:"header"`  // e.g. "Authorization" or "x-goog-api-key"
	Format      string      `json:"format"`  // e.g. "Bearer %s" or "%s"
	Strategy    string      `json:"strategy"` // "round_robin" or "priority"
	CooldownSec int         `json:"cooldown_sec"`
	Keys        []*KeyEntry `json:"keys"`

	nextIdx int
	mutex   sync.RWMutex
}

// PoolManager oversees all provider pools and handles rotation and failover
type PoolManager struct {
	pools     map[string]*ProviderPool
	stateFile string
	mutex     sync.RWMutex
}

// NewPoolManager initializes standard provider pools and loads saved configurations
func NewPoolManager(stateDir string) *PoolManager {
	if stateDir == "" {
		home, _ := os.UserHomeDir()
		stateDir = filepath.Join(home, ".cred-butler")
	}
	os.MkdirAll(stateDir, 0755)

	pm := &PoolManager{
		pools:     make(map[string]*ProviderPool),
		stateFile: filepath.Join(stateDir, "pools_config.json"),
	}

	pm.initStandardPools()
	pm.loadConfig()

	return pm
}

func (pm *PoolManager) initStandardPools() {
	standard := []*ProviderPool{
		{
			Provider:    "groq",
			DisplayName: "Groq (Llama 3.3 / Qwen / R1 Free Tier)",
			Pattern:     "api.groq.com",
			Header:      "Authorization",
			Format:      "Bearer %s",
			Strategy:    "round_robin",
			CooldownSec: 60,
			Keys:        make([]*KeyEntry, 0),
		},
		{
			Provider:    "deepseek",
			DisplayName: "DeepSeek (V3 / R1 Cheap Tier)",
			Pattern:     "api.deepseek.com",
			Header:      "Authorization",
			Format:      "Bearer %s",
			Strategy:    "priority",
			CooldownSec: 30,
			Keys:        make([]*KeyEntry, 0),
		},
		{
			Provider:    "gemini",
			DisplayName: "Google AI Studio (Gemini 2.0 Flash/Pro Free)",
			Pattern:     "generativelanguage.googleapis.com",
			Header:      "x-goog-api-key",
			Format:      "%s",
			Strategy:    "round_robin",
			CooldownSec: 60,
			Keys:        make([]*KeyEntry, 0),
		},
		{
			Provider:    "cerebras",
			DisplayName: "Cerebras (Llama 3.3 70B Ultra-Fast Free)",
			Pattern:     "api.cerebras.ai",
			Header:      "Authorization",
			Format:      "Bearer %s",
			Strategy:    "round_robin",
			CooldownSec: 60,
			Keys:        make([]*KeyEntry, 0),
		},
		{
			Provider:    "mistral",
			DisplayName: "Mistral / Codestral",
			Pattern:     "mistral.ai",
			Header:      "Authorization",
			Format:      "Bearer %s",
			Strategy:    "priority",
			CooldownSec: 60,
			Keys:        make([]*KeyEntry, 0),
		},
		{
			Provider:    "openrouter",
			DisplayName: "OpenRouter (Unified Aggregator)",
			Pattern:     "openrouter.ai",
			Header:      "Authorization",
			Format:      "Bearer %s",
			Strategy:    "priority",
			CooldownSec: 45,
			Keys:        make([]*KeyEntry, 0),
		},
		{
			Provider:    "github_models",
			DisplayName: "GitHub Models (Free Tier)",
			Pattern:     "models.inference.ai.azure.com",
			Header:      "Authorization",
			Format:      "Bearer %s",
			Strategy:    "round_robin",
			CooldownSec: 60,
			Keys:        make([]*KeyEntry, 0),
		},
	}

	for _, p := range standard {
		pm.pools[p.Provider] = p
	}
}

func (pm *PoolManager) loadConfig() {
	data, err := os.ReadFile(pm.stateFile)
	if err != nil {
		return
	}

	var saved map[string]*ProviderPool
	if err := json.Unmarshal(data, &saved); err != nil {
		return
	}

	for k, sp := range saved {
		if p, ok := pm.pools[k]; ok {
			p.Strategy = sp.Strategy
			p.CooldownSec = sp.CooldownSec
			if len(sp.Keys) > 0 {
				p.Keys = sp.Keys
			}
		} else {
			pm.pools[k] = sp
		}
	}
}

func (pm *PoolManager) SaveConfig() error {
	pm.mutex.RLock()
	defer pm.mutex.RUnlock()

	data, err := json.MarshalIndent(pm.pools, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(pm.stateFile, data, 0600)
}

// SyncWithVault discovers all secrets matching provider conventions and ensures they exist in pools
func (pm *PoolManager) SyncWithVault(v *Vault) {
	pm.mutex.Lock()
	defer pm.mutex.Unlock()

	secrets := v.ListSecrets(false)
	for _, sec := range secrets {
		poolKey := sec.Provider
		if poolKey == "github" && strings.Contains(strings.ToUpper(sec.Key), "MODEL") {
			poolKey = "github_models"
		}

		pool, ok := pm.pools[poolKey]
		if !ok {
			continue
		}

		pool.mutex.Lock()
		exists := false
		for _, k := range pool.Keys {
			if k.SecretRef == sec.Key {
				exists = true
				if sec.Account != "" && sec.Account != "Default" {
					k.AccountName = sec.Account
				}
				break
			}
		}

		if !exists {
			accName := sec.Account
			if accName == "" || accName == "Default" {
				accName = fmt.Sprintf("Key %d (%s)", len(pool.Keys)+1, sec.Key)
			}
			newKey := &KeyEntry{
				ID:          fmt.Sprintf("%s_%s", pool.Provider, sec.Key),
				SecretRef:   sec.Key,
				AccountName: accName,
				Priority:    len(pool.Keys) + 1,
			}
			pool.Keys = append(pool.Keys, newKey)
			log.Printf("[pool] Added key %s to pool %s", sec.Key, pool.Provider)
		}
		pool.mutex.Unlock()
	}
}

// FindPoolForURL returns the ProviderPool matching the target URL pattern
func (pm *PoolManager) FindPoolForURL(targetURL string) *ProviderPool {
	pm.mutex.RLock()
	defer pm.mutex.RUnlock()

	for _, pool := range pm.pools {
		if strings.Contains(targetURL, pool.Pattern) {
			return pool
		}
	}
	return nil
}

// GetPool returns a provider pool by name
func (pm *PoolManager) GetPool(provider string) *ProviderPool {
	pm.mutex.RLock()
	defer pm.mutex.RUnlock()
	return pm.pools[provider]
}

// ListPools returns all provider pools with current cooldown status updated
func (pm *PoolManager) ListPools() []*ProviderPool {
	pm.mutex.RLock()
	defer pm.mutex.RUnlock()

	now := time.Now()
	result := make([]*ProviderPool, 0, len(pm.pools))

	for _, pool := range pm.pools {
		pool.mutex.Lock()
		for _, key := range pool.Keys {
			if key.CoolingDown {
				if now.After(key.CooldownUntil) {
					key.CoolingDown = false
					key.CooldownRemaining = 0
				} else {
					key.CooldownRemaining = int(key.CooldownUntil.Sub(now).Seconds())
				}
			} else {
				key.CooldownRemaining = 0
			}
		}
		pool.mutex.Unlock()

		result = append(result, pool)
	}

	return result
}

// GetNextKey selects an available, non-cooling key from the pool based on strategy
func (p *ProviderPool) GetNextKey(v *Vault) (*KeyEntry, string, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	now := time.Now()

	// Update cooling states
	for _, k := range p.Keys {
		if k.CoolingDown && now.After(k.CooldownUntil) {
			k.CoolingDown = false
			k.CooldownRemaining = 0
		}
	}

	// Filter available non-cooling keys
	available := make([]*KeyEntry, 0)
	for _, k := range p.Keys {
		if !k.CoolingDown {
			available = append(available, k)
		}
	}

	if len(available) == 0 {
		if len(p.Keys) == 0 {
			return nil, "", fmt.Errorf("no keys configured in pool '%s'", p.Provider)
		}
		// Find key with earliest cooldown expiration
		earliest := p.Keys[0]
		for _, k := range p.Keys {
			if k.CooldownUntil.Before(earliest.CooldownUntil) {
				earliest = k
			}
		}
		remaining := int(earliest.CooldownUntil.Sub(now).Seconds())
		return nil, "", fmt.Errorf("all keys in '%s' pool are rate-limited (cool-off: %ds remaining on earliest)", p.Provider, remaining)
	}

	var selected *KeyEntry

	if p.Strategy == "priority" {
		// Pick lowest priority number (1 is best)
		best := available[0]
		for _, k := range available {
			if k.Priority < best.Priority {
				best = k
			}
		}
		selected = best
	} else {
		// Round-robin
		idx := p.nextIdx % len(available)
		selected = available[idx]
		p.nextIdx++
	}

	secretVal, ok := v.GetSecret(selected.SecretRef)
	if !ok || secretVal == "" {
		return nil, "", fmt.Errorf("secret '%s' not found or empty in vault", selected.SecretRef)
	}

	selected.LastUsedAt = now
	return selected, secretVal, nil
}

// ReportResult updates key status based on upstream response
func (p *ProviderPool) ReportResult(keyID string, statusCode int, errMsg string) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	for _, k := range p.Keys {
		if k.ID == keyID {
			if statusCode == 429 {
				k.CoolingDown = true
				cd := p.CooldownSec
				if cd <= 0 {
					cd = 60
				}
				k.CooldownUntil = time.Now().Add(time.Duration(cd) * time.Second)
				k.RateLimit429Count++
				k.LastError = fmt.Sprintf("HTTP 429 (Rate Limited): %s", errMsg)
				log.Printf("[pool %s] Key %s put into %ds cooldown due to 429", p.Provider, k.ID, cd)
			} else if statusCode < 400 {
				k.SuccessCount++
				k.LastError = ""
			} else {
				k.LastError = fmt.Sprintf("HTTP %d: %s", statusCode, errMsg)
			}
			break
		}
	}
}

// ResetCooldowns clears the cooling down state on all keys in the pool
func (p *ProviderPool) ResetCooldowns() {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	for _, k := range p.Keys {
		k.CoolingDown = false
		k.CooldownUntil = time.Time{}
		k.CooldownRemaining = 0
	}
}

// ResetAllCooldowns clears cooldowns across all pools
func (pm *PoolManager) ResetAllCooldowns() {
	pm.mutex.RLock()
	defer pm.mutex.RUnlock()

	for _, pool := range pm.pools {
		pool.ResetCooldowns()
	}
}
