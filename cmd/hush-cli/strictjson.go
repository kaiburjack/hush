package main

import (
	"encoding/json"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

// JSON from a sender, a responder or a key file is read the way the web app
// reads it (JSON.parse with exact property names), never with Go's
// case-insensitive struct matching: {"FIELD":"label"} must not count as
// "field", and {"field":"note","Field":"label"} must not read as "label".
// Duplicate names (exactly or only in case) are refused outright: no
// browser or CLI writes them, and two parsers could pick different ones.

// strictObject parses data as one strict JSON object (hushcrypto.StrictObject:
// valid UTF-8, unique names at every level, also across case, as the web's
// parseStrictJSON) and returns its members by exact name.
func strictObject(data []byte) (map[string]json.RawMessage, error) {
	return hushcrypto.StrictObject(data)
}

// parsePayloadStrict parses a decrypted secret payload (text, or a file's
// metadata) like the web app (hushcrypto.ParsePayload reads it strictly).
func parsePayloadStrict(plain []byte) (any, error) {
	return hushcrypto.ParsePayload(plain)
}

// jsonString reads a member that must be a JSON string (null, numbers and
// other types are refused, as the web's typeof checks do).
func jsonString(m map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := m[name]
	if !ok || len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// jsonBool reads a member that must be true or false (not null).
func jsonBool(m map[string]json.RawMessage, name string) (value, ok bool) {
	switch string(m[name]) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}
