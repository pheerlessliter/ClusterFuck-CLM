// Package apispec embeds the OpenAPI contract that the server, web UI and
// Terraform provider are all built from.
package apispec

import _ "embed"

//go:embed openapi.yaml
var YAML []byte
