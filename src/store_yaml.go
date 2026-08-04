package main

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// YAMLStore retrieves credentials from a YAML file
// This is a reference implementation for adding new store types
//
// File format:
//
//	GITHUB_TOKEN: ghp_xxxxx
//	JIRA_USERNAME: user@example.com
//	JIRA_API_TOKEN: xxxxx
type YAMLStore struct {
	credentials map[string]string
	filepath    string
}

// NewYAMLStore creates a new YAML credential store
// If filePath is empty, uses default: ~/.cred-butler/credentials.yaml
func NewYAMLStore(filePath string) (*YAMLStore, error) {
	if filePath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("cannot determine home directory: %w", err)
		}
		filePath = filepath.Join(home, ".cred-butler", "credentials.yaml")
	}

	store := &YAMLStore{
		filepath:    filePath,
		credentials: make(map[string]string),
	}

	if err := store.load(); err != nil {
		return nil, err
	}

	return store, nil
}

func (s *YAMLStore) load() error {
	data, err := os.ReadFile(s.filepath)
	if err != nil {
		if os.IsNotExist(err) {
			// Empty store is OK - useful for testing
			return nil
		}
		return fmt.Errorf("failed to read yaml store %s: %w", s.filepath, err)
	}

	if err := yaml.Unmarshal(data, &s.credentials); err != nil {
		return fmt.Errorf("failed to parse yaml store %s: %w", s.filepath, err)
	}

	return nil
}

func (s *YAMLStore) Get(reference string) (string, error) {
	// Reference is simply the key in the YAML file
	value, ok := s.credentials[reference]
	if !ok {
		return "", fmt.Errorf("credential not found in yaml store: %s", reference)
	}
	return value, nil
}

func (s *YAMLStore) Type() string {
	return "yaml"
}

// Reload reloads the YAML file from disk
// Useful for testing and development
func (s *YAMLStore) Reload() error {
	return s.load()
}
