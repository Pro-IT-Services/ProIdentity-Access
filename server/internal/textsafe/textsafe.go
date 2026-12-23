// Package textsafe prepares text that came from outside (usernames, device
// names) before it is shown somewhere that can't tell it apart from this
// server's own words: a phone's approval screen, an alert.
package textsafe

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	// Seven or more digits, however they are spaced, can be tapped as a phone number.
	longNumberRe = regexp.MustCompile(`\p{Nd}(?:[ \-()]*\p{Nd}){6,}`)
	schemeRe     = regexp.MustCompile(`(?i)\b(tel|sms|mailto|geo|facetime|data|javascript):|([a-z][a-z0-9+.-]{1,20}):(//)`)
	wwwRe        = regexp.MustCompile(`(?i)\bwww\.`)
)

// Clean is for text anyone can choose, such as the name a device registered
// with. It keeps only characters that can't build a link or an address:
// letters, digits, spaces and a little punctuation. Listing what is allowed,
// not what is dangerous, covers look-alike dots and kinds of link not thought
// of here.
func Clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsLetter(r), unicode.IsMark(r), unicode.Is(unicode.Nd, r):
			return r
		case r == '-', r == '_', r == '(', r == ')', r == '#', r == '\'', r == '’':
			return r
		}
		return ' '
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	s = longNumberRe.ReplaceAllString(s, "(number)")
	return Truncate(s, max)
}

// Line is for text this server or its admins wrote, where dots and the like
// belong. It keeps it to one visible line and breaks full links.
func Line(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		// Control characters, and the invisible ones that reorder or hide text.
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		// Dots that look and link like a full stop.
		case r == 0x3002 || r == 0xFF0E || r == 0xFF61 || r == 0x2024:
			return '.'
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	s = schemeRe.ReplaceAllString(s, "$1$2[:]$3")
	s = wwwRe.ReplaceAllString(s, "www[.]")
	return Truncate(s, max)
}

// Truncate cuts s to at most max characters.
func Truncate(s string, max int) string {
	r := []rune(s)
	if max <= 0 || len(r) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	return string(r[:max-1]) + "…"
}
