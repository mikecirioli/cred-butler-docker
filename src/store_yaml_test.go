package main

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func createTempYAML(t *testing.T, data map[string]string) string {
	t.Helper()

	tmpfile := filepath.Join(os.TempDir(), "cred-butler-test-"+t.Name()+".yaml")

	// Build YAML content
	dataBytes, err := yaml.Marshal(data)
	if err != nil {
		t.Fatalf("Failed to marshal YAML: %v", err)
	}

	if err := os.WriteFile(tmpfile, dataBytes, 0600); err != nil {
		t.Fatalf("Failed to create temp YAML: %v", err)
	}

	t.Cleanup(func() {
		os.Remove(tmpfile)
	})

	return tmpfile
}

func TestYAMLStore_Get(t *testing.T) {
	tmpfile := createTempYAML(t, map[string]string{
		"TEST_TOKEN": "secret123",
		"TEST_USER":  "testuser",
	})

	store, err := NewYAMLStore(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create YAML store: %v", err)
	}

	// Test successful get
	value, err := store.Get("TEST_TOKEN")
	if err != nil {
		t.Fatalf("Failed to get credential: %v", err)
	}
	if value != "secret123" {
		t.Errorf("Expected 'secret123', got '%s'", value)
	}

	// Test another key
	value, err = store.Get("TEST_USER")
	if err != nil {
		t.Fatalf("Failed to get credential: %v", err)
	}
	if value != "testuser" {
		t.Errorf("Expected 'testuser', got '%s'", value)
	}
}

func TestYAMLStore_NotFound(t *testing.T) {
	tmpfile := createTempYAML(t, map[string]string{
		"TEST_TOKEN": "secret123",
	})

	store, err := NewYAMLStore(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create YAML store: %v", err)
	}

	// Test missing key
	_, err = store.Get("MISSING_KEY")
	if err == nil {
		t.Error("Expected error for missing key")
	}
}

func TestYAMLStore_EmptyFile(t *testing.T) {
	tmpfile := filepath.Join(os.TempDir(), "cred-butler-test-empty.yaml")
	if err := os.WriteFile(tmpfile, []byte(""), 0600); err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpfile)

	store, err := NewYAMLStore(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create YAML store with empty file: %v", err)
	}

	// Should succeed but have no credentials
	_, err = store.Get("ANY_KEY")
	if err == nil {
		t.Error("Expected error for missing key in empty store")
	}
}

func TestYAMLStore_FileNotExists(t *testing.T) {
	// Use a non-existent file path
	tmpfile := filepath.Join(os.TempDir(), "cred-butler-test-nonexistent-"+t.Name()+".yaml")

	// Should succeed (empty store is OK for testing)
	store, err := NewYAMLStore(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create YAML store with non-existent file: %v", err)
	}

	// Should have no credentials
	_, err = store.Get("ANY_KEY")
	if err == nil {
		t.Error("Expected error for missing key in non-existent file store")
	}
}

func TestYAMLStore_Reload(t *testing.T) {
	tmpfile := createTempYAML(t, map[string]string{
		"TEST_TOKEN": "secret123",
	})

	store, err := NewYAMLStore(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create YAML store: %v", err)
	}

	// Verify initial value
	value, err := store.Get("TEST_TOKEN")
	if err != nil {
		t.Fatalf("Failed to get initial credential: %v", err)
	}
	if value != "secret123" {
		t.Errorf("Expected 'secret123', got '%s'", value)
	}

	// Update the file
	newContent := "TEST_TOKEN: newsecret456\nNEW_KEY: newvalue\n"
	if err := os.WriteFile(tmpfile, []byte(newContent), 0600); err != nil {
		t.Fatalf("Failed to update YAML file: %v", err)
	}

	// Reload
	if err := store.Reload(); err != nil {
		t.Fatalf("Failed to reload: %v", err)
	}

	// Verify updated value
	value, err = store.Get("TEST_TOKEN")
	if err != nil {
		t.Fatalf("Failed to get updated credential: %v", err)
	}
	if value != "newsecret456" {
		t.Errorf("Expected 'newsecret456', got '%s'", value)
	}

	// Verify new key exists
	value, err = store.Get("NEW_KEY")
	if err != nil {
		t.Fatalf("Failed to get new key: %v", err)
	}
	if value != "newvalue" {
		t.Errorf("Expected 'newvalue', got '%s'", value)
	}
}

func TestYAMLStore_Type(t *testing.T) {
	tmpfile := createTempYAML(t, map[string]string{})

	store, err := NewYAMLStore(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create YAML store: %v", err)
	}

	if store.Type() != "yaml" {
		t.Errorf("Expected type 'yaml', got '%s'", store.Type())
	}
}

func TestYAMLStore_SpecialCharacters(t *testing.T) {
	tmpfile := createTempYAML(t, map[string]string{
		"BEARER_TOKEN": "Bearer ghp_abc123xyz",
		"BASIC_AUTH":   "Basic dXNlcjpwYXNz",
		"COMPLEX":      "value with spaces and special: chars!",
	})

	store, err := NewYAMLStore(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create YAML store: %v", err)
	}

	tests := []struct {
		key      string
		expected string
	}{
		{"BEARER_TOKEN", "Bearer ghp_abc123xyz"},
		{"BASIC_AUTH", "Basic dXNlcjpwYXNz"},
		{"COMPLEX", "value with spaces and special: chars!"},
	}

	for _, tt := range tests {
		value, err := store.Get(tt.key)
		if err != nil {
			t.Errorf("Failed to get %s: %v", tt.key, err)
			continue
		}
		if value != tt.expected {
			t.Errorf("Key %s: expected '%s', got '%s'", tt.key, tt.expected, value)
		}
	}
}
