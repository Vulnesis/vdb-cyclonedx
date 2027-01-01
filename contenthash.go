package cyclonedx

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// ContentHash is a SHA-256 over what a document lists: its subject, components,
// services and dependency graph. Two documents of an unchanged host have the same
// hash, although each has its own serial number, time and tool version. The order
// of the components counts; the builders of this package write a fixed one.
func ContentHash(data []byte) (string, error) {
	var doc struct {
		Metadata struct {
			Component json.RawMessage `json:"component"`
		} `json:"metadata"`
		Components   json.RawMessage `json:"components"`
		Services     json.RawMessage `json:"services"`
		Dependencies json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", fmt.Errorf("content hash: %w", err)
	}
	// Marshal compacts the raw parts, so indentation does not count.
	b, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("content hash: %w", err)
	}
	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:]), nil
}
