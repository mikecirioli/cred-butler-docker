package main

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// MockStore for testing
type MockStore struct {
	data map[string]string
	err  error
}

func (m *MockStore) Get(reference string) (string, error) {
	if m.err != nil {
		return "", m.err
	}
	if value, ok := m.data[reference]; ok {
		return value, nil
	}
	return "", fmt.Errorf("not found: %s", reference)
}

func (m *MockStore) Type() string {
	return "mock"
}

func TestStoreCache_Disabled(t *testing.T) {
	cache := NewStoreCache()

	// Set with TTL=0 (cache disabled)
	cache.Set("key1", "value1", 0)

	// Should not be cached
	if value, ok := cache.Get("key1"); ok {
		t.Errorf("Expected cache miss, got value: %s", value)
	}
}

func TestStoreCache_Enabled(t *testing.T) {
	cache := NewStoreCache()

	// Set with TTL=60 seconds
	cache.Set("key1", "value1", 60)

	// Should be cached
	value, ok := cache.Get("key1")
	if !ok {
		t.Fatal("Expected cache hit")
	}
	if value != "value1" {
		t.Errorf("Expected 'value1', got '%s'", value)
	}
}

func TestStoreCache_Expiry(t *testing.T) {
	cache := NewStoreCache()

	// Set with very short TTL
	cache.Set("key1", "value1", 1) // 1 second

	// Should be cached immediately
	if _, ok := cache.Get("key1"); !ok {
		t.Fatal("Expected cache hit immediately after set")
	}

	// Wait for expiry
	time.Sleep(2 * time.Second)

	// Should be expired
	if value, ok := cache.Get("key1"); ok {
		t.Errorf("Expected cache miss after expiry, got value: %s", value)
	}
}

func TestStoreCache_Clear(t *testing.T) {
	cache := NewStoreCache()

	cache.Set("key1", "value1", 60)
	cache.Set("key2", "value2", 60)

	// Verify cached
	if _, ok := cache.Get("key1"); !ok {
		t.Fatal("Expected key1 cached")
	}

	// Clear cache
	cache.Clear()

	// Should be gone
	if _, ok := cache.Get("key1"); ok {
		t.Error("Expected cache cleared for key1")
	}
	if _, ok := cache.Get("key2"); ok {
		t.Error("Expected cache cleared for key2")
	}
}

func TestCreateStore_1Password(t *testing.T) {
	store, err := CreateStore("1password", nil)
	if err != nil {
		t.Fatalf("Failed to create 1password store: %v", err)
	}

	if store.Type() != "1password" {
		t.Errorf("Expected type '1password', got '%s'", store.Type())
	}
}

func TestCreateStore_YAML(t *testing.T) {
	// Create temp YAML file
	tmpfile := "/tmp/test-cred-butler-creds.yaml"
	defer func() {
		// Cleanup is best-effort
		_ = os.Remove(tmpfile)
	}()

	yamlContent := `
TEST_TOKEN: secret123
TEST_USER: testuser
`
	if err := os.WriteFile(tmpfile, []byte(yamlContent), 0600); err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}

	store, err := CreateStore("yaml", map[string]interface{}{"filepath": tmpfile})
	if err != nil {
		t.Fatalf("Failed to create yaml store: %v", err)
	}

	if store.Type() != "yaml" {
		t.Errorf("Expected type 'yaml', got '%s'", store.Type())
	}
}

func TestCreateStore_Unknown(t *testing.T) {
	_, err := CreateStore("unknown", nil)
	if err == nil {
		t.Error("Expected error for unknown store type")
	}
}
