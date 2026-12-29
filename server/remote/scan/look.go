package scan

import "encoding/binary"

// Tools are ClamAV and 7-Zip in the box of one copy.
type Tools interface {
	// Clam checks one file as it is.
	Clam(file string) Verdict
	// Open unpacks a file into a new folder of its own and gives everything that has come out, without links. secret is empty if there
	// is none. Whatever isn't an archive gives false and Clean. If too much comes out, nothing of it is given: a bomb isn't worth an hour.
	Open(file, secret string) (parts []string, archive bool, v Verdict)
	// Drop deletes the parts of one file again.
	Drop(parts []string)
	// Give is told each part before that, but for threats, for whoever wants to see them, too. opened: something has come out of this one.
	Give(part string, opened bool)
}

// Parts is somebody who wants to see them: Part says that the next one begins, and then come its bytes.
type Parts interface {
	Part(opened bool)
	Data(b []byte)
}

// Look is what is done with each file: ClamAV looks at it, 7-Zip opens it if it knows how, and the same with each part. ClamAV opens much by
// itself, but it doesn't say what it couldn't open: it calls a disk image, a damaged ZIP or an Office file with a password clean. So 7-Zip opens
// all that it knows, also what ClamAV has opened. A threat ends it at once, also beside something that can't be opened.
func Look(t Tools, file, secret string) Verdict {
	left := MaxCount
	return look(t, file, secret, 0, &left)
}

func look(t Tools, file, secret string, depth int, left *int) Verdict {
	if *left--; *left < 0 {
		return Not(WhyTooMany)
	}
	v := t.Clam(file).Known()
	if v.Result == Threat {
		return v
	}
	parts, archive, opened := t.Open(file, secret)
	defer t.Drop(parts)
	if depth > 0 {
		t.Give(file, len(parts) > 0)
	}
	if !archive {
		return v // also a PDF with a password, which only ClamAV recognises
	}
	if depth == MaxDepth {
		return Not(WhyTooDeep)
	}
	// 7-Zip has the last word about passwords: with the right one it has opened what ClamAV could not.
	if opened = opened.Known(); v == Not(WhyPassword) && opened.Result == Clean {
		v = opened
	}
	all := Worst(v, opened)
	for _, p := range parts {
		if all = Worst(all, look(t, p, secret, depth+1, left)); all.Result == Threat {
			return all
		}
	}
	return all
}

// NotAs are kinds as which 7-Zip opens no file. It doesn't take a program apart into its sections; an installer within one it still finds. And
// two kinds have no mark at their beginning, so 7-Zip takes many small files for one, as a part of every fourth Word and Excel file up to 2003, and
// says that they are damaged. Nobody uses lzma86, and lzma is tried where xz would open it, too.
func NotAs(head []byte) []string {
	not := []string{"-stxPE", "-stxELF", "-stxMachO", "-stxCOFF", "-stxTE", "-stxlzma86"}
	if !isLZMA(head) {
		not = append(not, "-stxlzma")
	}
	return not
}

// isLZMA is what xz looks at: possible settings, a size of the dictionary that programs use, and a size of the content that somebody could have.
func isLZMA(head []byte) bool {
	if len(head) < 13 || head[0] >= 225 {
		return false
	}
	words, size := binary.LittleEndian.Uint32(head[1:]), binary.LittleEndian.Uint64(head[5:])
	rest := words & (words - 1) // without its lowest bit: 2^n, or 2^n + 2^(n-1)
	usual := words != 0 && (rest == 0 || rest == words&-words<<1) || words == 1<<32-1
	return usual && size != 0 && (size == 1<<64-1 || size < 1<<38)
}
