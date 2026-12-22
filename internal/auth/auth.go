// Package auth handles passwords, secrets and sign-in throttling.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

// Argon2id settings from the OWASP password storage guidance.
const (
	argonTime    = 2
	argonMemory  = 19 * 1024
	argonThreads = 1
)

// hashing limits how much memory simultaneous sign-ins can take.
var hashing = make(chan struct{}, 8)

func derive(password string, salt []byte, time, memory uint32, threads uint8) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(password), salt, time, memory, threads, 32)
}

func HashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	enc := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		enc(salt), enc(derive(password, salt, argonTime, argonMemory, argonThreads)))
}

var unknownUser = sync.OnceValue(func() string { return HashPassword(rand.Text()) })

// CheckPassword compares a password with a stored hash. An empty hash stands
// for an unknown user: it takes as long as a real check and always fails, so
// timing does not reveal which usernames exist.
func CheckPassword(hash, password string) bool {
	known := hash != ""
	if !known {
		hash = unknownUser()
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 6 {
		return false
	}
	var memory, time uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derive(password, salt, time, memory, threads), want) == 1 && known
}

// NewSecret returns a random secret and the hash to store in its place.
func NewSecret(prefix string) (secret string, hash []byte) {
	secret = prefix + rand.Text()
	return secret, HashSecret(secret)
}

// HashSecret needs no salt or stretching: secrets are random, not chosen.
func HashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// Throttle blocks a key after too many failures within a window.
type Throttle struct {
	Max    int
	Window time.Duration

	mu       sync.Mutex
	failures map[string][]time.Time
}

func (t *Throttle) Blocked(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.recent(key)) >= t.Max
}

func (t *Throttle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failures == nil {
		t.failures = map[string][]time.Time{}
	}
	if len(t.failures) > 10000 {
		for k := range t.failures {
			t.recent(k)
		}
	}
	t.failures[key] = append(t.recent(key), time.Now())
}

func (t *Throttle) Reset(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.failures, key)
}

func (t *Throttle) recent(key string) []time.Time {
	list := t.failures[key]
	for len(list) > 0 && time.Since(list[0]) > t.Window {
		list = list[1:]
	}
	if len(list) == 0 {
		delete(t.failures, key)
	} else {
		t.failures[key] = list
	}
	return list
}
