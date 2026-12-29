package text

import (
	"slices"
	"sync"
	"unicode/utf8"
)

// isNFC reports whether s is UTF-8 in Unicode's normal form C, in which every character has
// only one spelling. Go's own library has no public function for it, and golang.org/x/text isn't
// among the packages of remote management.
func isNFC(s string) bool {
	ascii := true
	for i := range len(s) {
		ascii = ascii && s[i] < utf8.RuneSelf
	}
	return ascii || string(compose(decompose(s))) == s
}

// NFC is the one spelling in which two names are compared.
func NFC(s string) string { return string(compose(decompose(s))) }

type nfcData struct {
	parts map[rune][]rune  // one step for pairs, all steps for the others
	whole map[[2]rune]rune // from a pair to its character
	class map[rune]uint8
}

var nfcTables = sync.OnceValue(func() nfcData {
	d := nfcData{map[rune][]rune{}, map[[2]rune]rune{}, map[rune]uint8{}}
	for t := []rune(nfcPairs); len(t) > 0; t = t[3:] {
		d.parts[t[0]], d.whole[[2]rune{t[1], t[2]}] = t[1:3], t[0]
	}
	for t := []rune(nfcOthers); len(t) > 0; t = t[2+t[1]:] {
		d.parts[t[0]] = t[2 : 2+t[1]]
	}
	for t := []rune(nfcClasses); len(t) > 0; t = t[3:] {
		for r := t[0]; r <= t[1]; r++ {
			d.class[r] = uint8(t[2])
		}
	}
	return d
})

// Hangul syllables are calculated (The Unicode Standard, section 3.12).
const (
	hangulS, hangulL, hangulV, hangulT = 0xac00, 0x1100, 0x1161, 0x11a7
	countL, countV, countT             = 19, 21, 28
)

func decompose(s string) (out []rune) {
	d := nfcTables()
	var add func(r rune)
	add = func(r rune) {
		if n := r - hangulS; n >= 0 && n < countL*countV*countT {
			out = append(out, hangulL+n/countT/countV, hangulV+n/countT%countV)
			if n%countT != 0 {
				out = append(out, hangulT+n%countT)
			}
			return
		}
		p := d.parts[r]
		for _, q := range p {
			add(q)
		}
		if p == nil {
			out = append(out, r)
		}
	}
	for _, r := range s {
		add(r)
	}
	// Marks behind one letter stand in the order of their classes.
	for i := 0; i < len(out); i++ {
		j := i
		for j < len(out) && d.class[out[j]] != 0 {
			j++
		}
		slices.SortStableFunc(out[i:j], func(a, b rune) int { return int(d.class[a]) - int(d.class[b]) })
		i = j
	}
	return out
}

func compose(in []rune) (out []rune) {
	d := nfcTables()
	letter, last := -1, uint8(0) // place of the last letter in out, class of the character before
	for _, r := range in {
		c := d.class[r]
		if letter >= 0 && (letter == len(out)-1 || last != 0 && last < c) {
			if w, ok := joined(d, out[letter], r); ok {
				out[letter] = w
				continue
			}
		}
		if c == 0 {
			letter = len(out)
		}
		last = c
		out = append(out, r)
	}
	return out
}

func joined(d nfcData, a, b rune) (rune, bool) {
	if l, v := a-hangulL, b-hangulV; l >= 0 && l < countL && v >= 0 && v < countV {
		return hangulS + (l*countV+v)*countT, true
	}
	if n, t := a-hangulS, b-hangulT; n >= 0 && n < countL*countV*countT && n%countT == 0 && t > 0 && t < countT {
		return a + t, true
	}
	w, ok := d.whole[[2]rune{a, b}]
	return w, ok
}
