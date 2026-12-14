package console

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var rawFS embed.FS

// DistFS returns the embedded WorkBuddy-style Web Console static filesystem.
func DistFS() fs.FS {
	sub, err := fs.Sub(rawFS, "dist")
	if err != nil {
		return rawFS
	}
	return sub
}
