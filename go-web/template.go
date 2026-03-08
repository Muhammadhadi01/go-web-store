package main

import (
	"html/template"
	"log"
)

func loadTemplates() *template.Template {
	tmpl, err := template.ParseGlob("templates/*.html")
	if err != nil {
		log.Fatal(err)
	}
	return tmpl
}
