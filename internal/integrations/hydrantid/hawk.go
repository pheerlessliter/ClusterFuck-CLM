package hydrantid

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

// hawkHeader signs a request with the Hawk scheme, using SHA-256.
// https://github.com/mozilla/hawk/blob/main/API.md
func hawkHeader(id, key, method string, u *url.URL, contentType string, body []byte, ts int64, nonce, ext string) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	hash := ""
	if body != nil {
		mediaType, _, _ := strings.Cut(contentType, ";")
		h := sha256.New()
		fmt.Fprintf(h, "hawk.1.payload\n%s\n%s\n", strings.ToLower(strings.TrimSpace(mediaType)), body)
		hash = base64.StdEncoding.EncodeToString(h.Sum(nil))
	}
	mac := hmac.New(sha256.New, []byte(key))
	fmt.Fprintf(mac, "hawk.1.header\n%d\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n",
		ts, nonce, strings.ToUpper(method), u.RequestURI(), strings.ToLower(u.Hostname()), port, hash, ext)

	header := fmt.Sprintf(`Hawk id="%s", ts="%d", nonce="%s"`, id, ts, nonce)
	if hash != "" {
		header += fmt.Sprintf(`, hash="%s"`, hash)
	}
	if ext != "" {
		header += fmt.Sprintf(`, ext="%s"`, ext)
	}
	return header + fmt.Sprintf(`, mac="%s"`, base64.StdEncoding.EncodeToString(mac.Sum(nil)))
}
