package server

import (
	"log"
	"strings"

	"github.com/chhamilton/lectern/internal/markdown"
)

type preflightField struct {
	name  string
	value string
}

func checkPreflightSecrets(surface, actor, provider, authMethod, target string, fields ...preflightField) []markdown.Diagnostic {
	var diags []markdown.Diagnostic
	for _, f := range fields {
		if strings.TrimSpace(f.value) == "" {
			continue
		}
		diags = append(diags, markdown.ScanSecrets(f.name, []byte(f.value))...)
	}
	if len(diags) > 0 {
		log.Printf("SECURITY [T1-SECRET] preflight rejected surface=%s actor=%q provider=%q auth=%s target=%q findings=%d detail=%q",
			surface, actor, provider, authMethod, target, len(diags), formatTier1Errors(diags))
	}
	return diags
}
