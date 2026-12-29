// Command script writes the script for Linux and the Mac, with the checksums of the four programs that build.ps1 has built and
// signed:
//
//	go run ./installer/script FOLDER VERSION
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"os"
	"path/filepath"

	"proidentity/remote/installer"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 {
		log.Fatal("script FOLDER VERSION")
	}
	folder, version := os.Args[1], os.Args[2]
	sums := map[string]string{}
	for _, s := range installer.UnixSystems {
		b, err := os.ReadFile(filepath.Join(folder, "agent-"+version+"-"+s))
		if err != nil {
			log.Fatal(err)
		}
		h := sha256.Sum256(b)
		sums[s] = hex.EncodeToString(h[:])
	}
	text, err := installer.Unix(sums)
	if err = errors.Join(err, os.WriteFile(filepath.Join(folder, "agent-"+version+"-setup.sh"), []byte(text), 0o644)); err != nil {
		log.Fatal(err)
	}
}
