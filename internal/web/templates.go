package web

import "html/template"

func parseWebTemplates() *template.Template {
	t := template.New("root")
	registerLayoutTemplates(t)
	registerWikiTemplates(t)
	registerAdminTemplates(t)
	registerReviewTemplates(t)
	return t
}
