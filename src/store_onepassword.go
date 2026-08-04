package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// OnePasswordStore retrieves credentials using 1Password CLI (op)
type OnePasswordStore struct{}

func NewOnePasswordStore() *OnePasswordStore {
	return &OnePasswordStore{}
}

func (s *OnePasswordStore) Get(reference string) (string, error) {
	// reference format: "op://Employee/dev-credentials/GITHUB_TOKEN"
	cmd := exec.Command("op", "read", reference)

	// Set up 1Password environment
	env := os.Environ()
	sshAuthSock := os.Getenv("SSH_AUTH_SOCK")
	if sshAuthSock == "" {
		// Fallback to default 1Password socket location
		homeDir := os.Getenv("HOME")
		if homeDir != "" {
			sshAuthSock = homeDir + "/.1password/agent.sock"
		}
	}

	// Filter out any existing SSH_AUTH_SOCK and add ours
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
		return "", fmt.Errorf("1password op read failed: %w: %s", err, stderr.String())
	}

	return strings.TrimSpace(stdout.String()), nil
}

func (s *OnePasswordStore) Type() string {
	return "1password"
}
