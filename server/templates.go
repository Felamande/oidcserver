package server

import (
	"embed"
	"html/template"
)

var (
	//go:embed templates/login.html
	templateFS embed.FS
	templates  = template.Must(template.ParseFS(templateFS, "templates/login.html"))
)

const (
	queryAuthRequestID = "authRequestID"
)
