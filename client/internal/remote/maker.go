package remote

import (
	"os"
	"path/filepath"

	"proidentity/remote/scan"
)

// Maker says who has signed a program, as this computer sees it. It is only shown, and decides nothing.
type Maker struct {
	Name string `json:"name"`
	By   string `json:"by"` // "": nobody, or the signature isn't valid
}

const mostMakers = 3

// madeBy looks at the programs among the chosen files, which lie here.
func (j *job) madeBy(paths []string) {
	var list []Maker
	for _, p := range paths {
		if len(list) == mostMakers {
			break
		}
		if f, err := os.Open(p); err == nil {
			if isProgram(f) {
				by, _ := signedBy(f)
				list = append(list, Maker{escaped(filepath.Base(p)), escaped(by)})
			}
			f.Close()
		}
	}
	j.set(func(c *Copy) { c.Makers = list })
}

func isProgram(f *os.File) bool {
	i, err := f.Stat()
	if err != nil || !i.Mode().IsRegular() {
		return i != nil && i.IsDir() && filepath.Ext(f.Name()) == ".app"
	}
	head := make([]byte, 8)
	n, _ := f.ReadAt(head, 0)
	return scan.IsProgram(head[:n]) || filepath.Ext(f.Name()) == ".msi"
}
