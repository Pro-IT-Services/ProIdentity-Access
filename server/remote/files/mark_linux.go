package files

import "os"

const marksFolders = false

func spelled(name string) string { return name }

// setMark does nothing: Linux has no such mark.
func setMark(*os.File) error { return nil }
