package files

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
)

// Listed is a list of files in the clipboard as Remote Desktop writes it (MS-RDPECLIP, 2.2.5.2.3), read and checked.
type Listed struct {
	Names []string // that the person has chosen
	// Items are at the same places as in the list. One without a path is left out: its name isn't allowed, it lies in
	// such a folder, or nobody knows how large it is.
	Items []Item
	Files uint32 // that aren't left out, with the folders
	Bytes uint64
	Left  uint32
}

// What a list has for each file: 592 bytes.
const (
	oneListed      = 592
	atKind         = 36 // FILE_ATTRIBUTE_…
	atTime         = 56 // of the last change, as Windows counts
	atSize         = 64 // the upper half first
	atName         = 72 // UTF-16, with a zero behind it
	hasAll         = 0x4000 | 0x40 | 0x20 | 4
	hasSize        = 0x40
	folderKind     = 0x10
	fileKind       = 0x80
	since1601      = 11644473600
	MaxListed      = 4 + MaxFiles*oneListed
	maxListedUnits = (oneListed-atName)/2 - 1
)

// List writes one. What is left out keeps its place, and nothing else of it stands there. A path that is too long is an
// error.
func List(all []Item) ([]byte, error) {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(all)))
	for _, i := range all {
		name := utf16.Encode([]rune(strings.ReplaceAll(i.Path, "/", `\`)))
		if len(name) > maxListedUnits {
			return nil, &Stop{WhyName, i.Path}
		}
		d := make([]byte, oneListed)
		if i.Path == "" {
			b = append(b, d...)
			continue
		}
		kind := uint32(fileKind)
		if i.Folder {
			kind = folderKind
		}
		binary.LittleEndian.PutUint32(d, hasAll)
		binary.LittleEndian.PutUint32(d[atKind:], kind)
		binary.LittleEndian.PutUint64(d[atTime:], (i.Time+since1601)*1e7)
		binary.LittleEndian.PutUint32(d[atSize:], uint32(i.Size>>32))
		binary.LittleEndian.PutUint32(d[atSize+4:], uint32(i.Size))
		for n, u := range name {
			binary.LittleEndian.PutUint16(d[atName+2*n:], u)
		}
		b = append(b, d...)
	}
	return b, nil
}

// ReadList reads one of the other side, which may be hacked. Each folder stands before what is in it. If nothing of it
// can be copied, that is an error, too.
func ReadList(b []byte) (*Listed, error) {
	if len(b) < 4 || (len(b)-4)%oneListed != 0 || binary.LittleEndian.Uint32(b) != uint32((len(b)-4)/oneListed) {
		return nil, &Stop{WhyOther, "a list of files that nobody can read"}
	}
	if len(b) > MaxListed {
		return nil, &Stop{WhyTooMany, ""}
	}
	l, folders, seen, first := &Listed{}, map[string]bool{}, map[string]bool{}, ""
	for b = b[4:]; len(b) > 0; b = b[oneListed:] {
		var name []uint16
		for at := atName; at < oneListed; at += 2 {
			u := binary.LittleEndian.Uint16(b[at:])
			if u == 0 {
				break
			}
			name = append(name, u)
		}
		i := Item{Path: strings.ReplaceAll(string(utf16.Decode(name)), `\`, "/"), Folder: binary.LittleEndian.Uint32(b[atKind:])&folderKind != 0}
		if t := binary.LittleEndian.Uint64(b[atTime:]) / 1e7; t > since1601 {
			i.Time = t - since1601
		}
		if !i.Folder {
			i.Size = uint64(binary.LittleEndian.Uint32(b[atSize:]))<<32 | uint64(binary.LittleEndian.Uint32(b[atSize+4:]))
		}
		in, chosen := "", true
		if n := strings.LastIndexByte(i.Path, '/'); n >= 0 {
			in, chosen = i.Path[:n], false
		}
		isLeft, isThere := folders[in]
		switch {
		case !chosen && !isThere, l.Bytes+i.Size < l.Bytes, i.Size > 1<<62:
			return nil, &Stop{WhyOther, i.Path}
		case isLeft, CheckInner(i.Path) != nil, seen[same(i.Path)], !i.Folder && binary.LittleEndian.Uint32(b)&hasSize == 0:
			if i.Folder && i.Path != "" {
				folders[i.Path] = true
			}
			if first == "" {
				first = i.Path
			}
			l.Left++
			l.Items = append(l.Items, Item{})
			continue
		}
		if seen[same(i.Path)] = true; i.Folder {
			folders[i.Path] = false
		}
		if chosen {
			l.Names = append(l.Names, i.Path)
		}
		l.Items, l.Files, l.Bytes = append(l.Items, i), l.Files+1, l.Bytes+i.Size
	}
	if len(l.Names) == 0 && l.Left > 0 {
		return nil, &Stop{WhyName, first}
	} else if len(l.Names) == 0 {
		return nil, &Stop{WhyNothing, ""}
	}
	if len(l.Names) > MaxNames {
		return nil, &Stop{WhyTooMany, ""}
	}
	return l, nil
}
