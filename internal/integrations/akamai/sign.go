package akamai

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
)

const maxSigned = 128 << 10

type credentials struct{ clientToken, accessToken, clientSecret string }

// authorization signs a request with Akamai's EdgeGrid scheme. That covers the
// start of a body, but only of a POST.
// https://techdocs.akamai.com/developer/docs/edgegrid
func (c credentials) authorization(r *http.Request, body []byte, timestamp, nonce string) string {
	header := fmt.Sprintf("EG1-HMAC-SHA256 client_token=%s;access_token=%s;timestamp=%s;nonce=%s;", c.clientToken, c.accessToken, timestamp, nonce)
	hash := ""
	if r.Method == http.MethodPost && len(body) > 0 {
		sum := sha256.Sum256(body[:min(len(body), maxSigned)])
		hash = base64.StdEncoding.EncodeToString(sum[:])
	}
	message := strings.Join([]string{r.Method, r.URL.Scheme, r.URL.Host, r.URL.RequestURI(), "", hash, header}, "\t")
	return header + "signature=" + mac(mac(c.clientSecret, timestamp), message)
}

func mac(key, message string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(message))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
