package main

import (
	"fmt"
	"sync"
	"time"
)

// CredentialStore retrieves credentials from a backend
type CredentialStore interface {
	// Get retrieves a credential value by reference
	Get(reference string) (string, error)

	// Type returns the store type identifier (e.g., "1password", "yaml")
	Type() string
}

// StoreCache provides optional caching for credential stores
// Cache is opt-in and disabled by default (TTL = 0)
type StoreCache struct {
	cache  map[string]*cachedValue
	mutex  sync.RWMutex
}

type cachedValue struct {
	value  string
	expiry time.Time
}

func NewStoreCache() *StoreCache {
	return &StoreCache{
		cache: make(map[string]*cachedValue),
	}
}

// Get retrieves from cache if valid, otherwise returns empty string
func (c *StoreCache) Get(key string) (string, bool) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	if cached, ok := c.cache[key]; ok {
		if time.Now().Before(cached.expiry) {
			return cached.value, true
		}
		// Expired - will be cleaned up on next Set
	}
	return "", false
}

// Set stores a value in cache with TTL (seconds)
func (c *StoreCache) Set(key string, value string, ttl int) {
	if ttl <= 0 {
		return // Cache disabled
	}

	c.mutex.Lock()
	defer c.mutex.Unlock()

	c.cache[key] = &cachedValue{
		value:  value,
		expiry: time.Now().Add(time.Duration(ttl) * time.Second),
	}
}

// Clear removes all cached values
func (c *StoreCache) Clear() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.cache = make(map[string]*cachedValue)
}

// CreateStore instantiates a store by type
func CreateStore(storeType string, config map[string]interface{}) (CredentialStore, error) {
	switch storeType {
	case "1password":
		return NewOnePasswordStore(), nil
	case "yaml":
		filepath := ""
		if config != nil {
			if fp, ok := config["filepath"].(string); ok {
				filepath = fp
			}
		}
		return NewYAMLStore(filepath)
	default:
		return nil, fmt.Errorf("unknown store type: %s (supported: 1password, yaml)", storeType)
	}
}
