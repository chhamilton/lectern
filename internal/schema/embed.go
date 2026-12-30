package schema

import _ "embed"

//go:embed templates/SCHEMA.md
var defaultSchemaMD []byte

//go:embed templates/policy.yaml
var defaultPolicyYAML []byte

// DefaultSchemaMarkdown returns a copy of the embedded default SCHEMA.md.
func DefaultSchemaMarkdown() []byte {
	out := make([]byte, len(defaultSchemaMD))
	copy(out, defaultSchemaMD)
	return out
}

// DefaultPolicyYAML returns a copy of the embedded default policy.yaml.
func DefaultPolicyYAML() []byte {
	out := make([]byte, len(defaultPolicyYAML))
	copy(out, defaultPolicyYAML)
	return out
}
