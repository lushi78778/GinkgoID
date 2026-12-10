package main

import (
	"bytes"
	"html/template"
	"log"
	"net/http"

	"github.com/lushi78778/GinkgoID/docs"
)

type demoTermsInfo struct {
	Operator     string
	Contact      string
	Version      string
	Distribution string
}

var termsPage = template.Must(template.ParseFS(pageFS, "templates/terms.html"))
var termsBody, termsBodyErr = docs.RenderArticle("RP-Demo-服务协议.md")

func (d *demo) terms(w http.ResponseWriter, _ *http.Request) {
	if termsBodyErr != nil {
		log.Printf("读取 Demo 协议: %v", termsBodyErr)
		http.Error(w, "协议暂时无法读取", http.StatusInternalServerError)
		return
	}
	info := d.termsInfo
	if info.Version == "" {
		info.Version = "local-draft"
	}
	var page bytes.Buffer
	if err := termsPage.Execute(&page, struct {
		demoTermsInfo
		Body template.HTML
	}{info, termsBody}); err != nil {
		log.Printf("渲染 Demo 协议: %v", err)
		http.Error(w, "协议暂时无法读取", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page.Bytes())
}
