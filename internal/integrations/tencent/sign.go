package tencent

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// sign adds a TC3-HMAC-SHA256 signature. It covers the content type, the host
// and the body, but not the action.
// https://www.tencentcloud.com/document/product/1007/36575
func sign(r *http.Request, body []byte, id, key string, now time.Time) {
	const service, signed = "ssl", "content-type;host"
	date := now.UTC().Format(time.DateOnly)
	scope := date + "/" + service + "/tc3_request"
	request := fmt.Sprintf("%s\n/\n\ncontent-type:%s\nhost:%s\n\n%s\n%s", r.Method, r.Header.Get("Content-Type"), r.URL.Host, signed, hash(body))
	message := fmt.Sprintf("TC3-HMAC-SHA256\n%d\n%s\n%s", now.Unix(), scope, hash([]byte(request)))
	derived := mac(mac(mac([]byte("TC3"+key), date), service), "tc3_request")
	r.Header.Set("X-TC-Timestamp", strconv.FormatInt(now.Unix(), 10))
	r.Header.Set("Authorization", fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%x", id, scope, signed, mac(derived, message)))
}

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func mac(key []byte, message string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(message))
	return h.Sum(nil)
}
