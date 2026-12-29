package text

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxName  = 80  // what a phone approval can show
	maxWhy   = 200 // one line
	maxMarks = 3   // in a row, as Hebrew with points needs them. More run into the field below or above
)

// CheckName is for every name and other value that approvers see, when it is saved and when
// it is read: they must see exactly what they sign.
func CheckName(s string) error {
	if strings.Contains(s, "  ") { // nobody sees the difference to one
		return errors.New("two spaces in a row")
	}
	return checkLine(s, maxName)
}

// CheckWhy is for the line in which somebody says why he needs something. Others decide by it.
func CheckWhy(s string) error {
	if len(s) < 3 {
		return errors.New("shorter than 3 characters")
	}
	return checkLine(s, maxWhy)
}

func checkLine(s string, most int) error {
	if err := checkText(s); err != nil {
		return err
	}
	switch {
	case len(s) > most:
		return fmt.Errorf("longer than %d bytes", most)
	case strings.TrimSpace(s) != s:
		return errors.New("a space at the start or end")
	case strings.Contains(s, "://"):
		return errors.New("contains ://")
	case unicode.IsMark([]rune(s)[0]):
		return errors.New("starts with a mark, which would be drawn onto what stands before the name")
	case marks(s) > maxMarks:
		return fmt.Errorf("more than %d marks in a row, which would cover what stands above or below", maxMarks)
	case strings.ContainsFunc(s, hidden):
		return errors.New("contains a character that can't be seen")
	}
	return nil
}

// marks counts the longest row of marks. All of them are drawn onto one letter.
func marks(s string) (most int) {
	n := 0
	for _, r := range s {
		if n++; !unicode.IsMark(r) {
			n = 0
		}
		most = max(most, n)
	}
	return most
}

// NameIn returns the name in our own words, for example Büro in `SSH in group "Büro"`, or
// nothing if there is none. Many characters look like quotation marks or like our words, so
// only the place counts: there is at most one name, as strconv.Quote writes it, and nothing
// stands behind it. Then everything from the first quotation mark on was typed by somebody.
func NameIn(words string) (string, error) {
	i := strings.IndexByte(words, '"')
	if i < 0 {
		return "", nil
	}
	name, err := strconv.Unquote(words[i:])
	if err != nil || name == "" || strconv.Quote(name) != words[i:] {
		return "", errors.New("something else than exactly one name from the first quotation mark to the end")
	}
	return name, nil
}

// Hidden is for names of files, which have further rules (package files).
func Hidden(r rune) bool { return hidden(r) }

// hidden is true for everything without a picture of its own: line breaks, control and
// direction characters, every space except the ordinary one, characters that this Unicode
// version doesn't know, and what stands in blank.
func hidden(r rune) bool {
	return !unicode.IsPrint(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) ||
		strings.ContainsRune(blank, r)
}

// blank are the letters, marks and symbols without a picture that no property of Unicode
// tells us: Braille pattern, Tifinagh joiner, replaced object, Brahmi joiner, two
// hieroglyphs, Khitan filler, Duployan selector, null notehead.
const blank = "\u2800\u2d7f\ufffc\U0001107f\U00013441\U00013442\U00016fe4\U0001bc9d\U0001d159"
