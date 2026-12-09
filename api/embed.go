// Package api embeds what the command tree is made from: the action
// registry's entries (their command words, arguments, flags, titles and docs
// anchors) and the API's OpenAPI document, both from the SDKs'
// conformance spec, and the console's registry (the commands, arguments
// and flags the docs name).
package api

import _ "embed"

//go:embed registry.json
var Registry []byte

//go:embed openapi.json
var OpenAPI []byte

//go:embed console.json
var Console []byte
