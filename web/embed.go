package web

import "embed"

//go:embed index.html
var files embed.FS

func Index() []byte {
	b, _ := files.ReadFile("index.html")
	return b
}
