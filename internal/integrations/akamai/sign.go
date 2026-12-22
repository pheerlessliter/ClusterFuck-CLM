package akamai

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
)

type credentials struct{ clientToken, accessToken, clientSecret string }

// authorization signs a request with Akamai's EdgeGrid scheme. It covers only
// requests without a body, which is all that reading needs.
// https://techdocs.akamai.com/developer/docs/edgegrid
func (c credentials) authorization(r *http.Request, timestamp, nonce string) string {
	header := fmt.Sprintf("EG1-HMAC-SHA256 client_token=%s;access_token=%s;timestamp=%s;nonce=%s;", c.clientToken, c.accessToken, timestamp, nonce)
	message := strings.Join([]string{r.Method, r.URL.Scheme, r.URL.Host, r.URL.RequestURI(), "", "", header}, "\t")
	return header + "signature=" + mac(mac(c.clientSecret, timestamp), message)
}

func mac(key, message string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(message))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
