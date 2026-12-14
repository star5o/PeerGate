package desktop

import (
	"embed"
	"io/fs"
)

//go:embed all:assets
var rawFS embed.FS

// AssetsFS returns the embedded Magpie-style desktop UI filesystem.
func AssetsFS() fs.FS {
	sub, err := fs.Sub(rawFS, "assets")
	if err != nil {
		return rawFS
	}
	return sub
}
