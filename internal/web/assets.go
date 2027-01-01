package web

import (
	_ "embed"
	"strings"
)

const guideHostPlaceholder = "https://<your-lectern-host>"

//go:embed static/app.css
var staticAppCSS []byte

//go:embed static/prefs.js
var staticPrefsJS []byte

//go:embed static/app.js
var staticAppJS []byte

//go:embed guides/SKILL.md
var embeddedSkillMD string

//go:embed guides/agent-system-prompt.md
var embeddedAgentSystemPrompt string

//go:embed guides/chat-distillation-prompt.md
var embeddedChatDistillPrompt string

func renderGuide(raw, publicBaseURL string) string {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" {
		return raw
	}
	return strings.ReplaceAll(raw, guideHostPlaceholder, base)
}

func resolvePublicMCPURL(publicBaseURL string) string {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" {
		return guideHostPlaceholder + "/mcp"
	}
	return base + "/mcp"
}
