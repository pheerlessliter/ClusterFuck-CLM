// Package secrets encrypts credentials before they are stored.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Box seals data with AES-256-GCM.
type Box struct{ aead cipher.AEAD }

func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, errors.New("the master key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead}, nil
}

// Seal encrypts data. The same context, such as the owning record's id, is
// needed to open it, so a value copied to another record is useless.
func (b *Box) Seal(data []byte, context string) []byte {
	return b.aead.Seal(nil, nil, data, []byte(context))
}

func (b *Box) Open(sealed []byte, context string) ([]byte, error) {
	data, err := b.aead.Open(nil, nil, sealed, []byte(context))
	if err != nil {
		return nil, errors.New("stored credentials could not be decrypted; the master key may have changed")
	}
	return data, nil
}

// Load reads a base64 master key from a file, creating the file if it is missing.
func Load(file string) (*Box, error) {
	text, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		text, err = create(file)
	}
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
	if err != nil {
		return nil, fmt.Errorf("master key: %s does not contain base64", file)
	}
	return New(key)
}

func create(file string) ([]byte, error) {
	key := make([]byte, 32)
	rand.Read(key)
	text := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	// Written in full and then linked into place, so that another process
	// starting now either wins outright or reads a complete key.
	tmp, err := os.CreateTemp(filepath.Dir(file), ".master-key-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(text)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return nil, err
	}
	if err := os.Link(tmp.Name(), file); errors.Is(err, os.ErrExist) {
		return os.ReadFile(file)
	} else if err != nil {
		return nil, err
	}
	return text, nil
}
