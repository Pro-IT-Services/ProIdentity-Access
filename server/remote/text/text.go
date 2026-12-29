// Package text defines the exact bytes of everything in remote management that is signed,
// hashed for a code or bound to a key:
//
//	label | 0x00 | number of fields (2 bytes) | for each field: length (4 bytes) | value
//
// Numbers are big-endian. Every text is a Go type in labels.go, and no other type is written
// or read. Its fields, in their order, are the fields of the text:
//
//	string            text: UTF-8 in form NFC, at least 1 byte
//	uint64            num: 8 bytes
//	bool              flag: "yes" or "no"
//	[n]byte           id, hash, key: exactly n bytes, not all zero
//	[]byte            bytes, at least 1
//	[]T               list: number (2 bytes), then for each: length (4 bytes), value
//	*T                opt: a list with 0 or 1 values
//	struct            a list of its fields
//	embedded struct   its fields stand directly in the text
//
// Every value has exactly one form, so equal bytes and equal contents are the same thing.
package text

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
)

const (
	maxField = 1 << 20
	maxText  = 8 << 20
)

// Labeled is one of the types in labels.go, never a pointer to one.
type Labeled interface{ label() string }

// ours refuses what isn't defined in this package. A type elsewhere that embeds one of ours
// has its label too, but other fields.
func ours(t reflect.Type) error {
	if t.PkgPath() != reflect.TypeFor[KeyMain]().PkgPath() {
		return fmt.Errorf("text: %v isn't a type of this package", t)
	}
	return nil
}

// Bytes builds the text of v.
func Bytes(v Labeled) ([]byte, error) {
	if err := ours(reflect.TypeOf(v)); err != nil {
		return nil, err
	}
	b, err := appendList(append([]byte(v.label()), 0), fields(reflect.ValueOf(v)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", v.label(), err)
	}
	if len(b) > maxText {
		return nil, fmt.Errorf("%s: longer than %d bytes", v.label(), maxText)
	}
	return b, nil
}

// Read reads a text that must have the label of T. Whoever reads a text knows which one
// belongs at this place, so a signature never counts for a second purpose.
func Read[T Labeled](b []byte) (T, error) {
	var v, none T
	if err := ours(reflect.TypeFor[T]()); err != nil {
		return none, err
	}
	if len(b) > maxText {
		return none, fmt.Errorf("%s: longer than %d bytes", v.label(), maxText)
	}
	rest, ok := bytes.CutPrefix(b, append([]byte(v.label()), 0))
	if !ok {
		return none, fmt.Errorf("the label is %q, expected %s", LabelOf(b), v.label())
	}
	if err := readList(rest, fields(reflect.ValueOf(&v).Elem())); err != nil {
		return none, fmt.Errorf("%s: %w", v.label(), err)
	}
	return v, nil
}

// Label is the label of a type, to choose between several.
func Label(v Labeled) string { return v.label() }

// LabelOf returns what stands before the first zero byte, for places where several texts
// are possible. It proves nothing: only Read does.
func LabelOf(b []byte) string {
	label, _, _ := bytes.Cut(b[:min(len(b), 100)], []byte{0})
	return string(label)
}

type field struct {
	name  string
	value reflect.Value
}

func fields(v reflect.Value) (out []field) {
	for i := range v.NumField() {
		if f := v.Type().Field(i); f.Anonymous {
			out = append(out, fields(v.Field(i))...)
		} else {
			out = append(out, field{f.Name, v.Field(i)})
		}
	}
	return out
}

func appendList(out []byte, list []field) ([]byte, error) {
	if len(list) > math.MaxUint16 {
		return nil, errors.New("too many values")
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(list)))
	for _, f := range list {
		b, err := value(f.value)
		if err == nil && len(b) > maxField {
			err = fmt.Errorf("longer than %d bytes", maxField)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.name, err)
		}
		out = append(binary.BigEndian.AppendUint32(out, uint32(len(b))), b...)
	}
	return out, nil
}

// items are the values of a list or an opt.
func items(v reflect.Value) (out []field) {
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		return []field{{"value", v.Elem()}}
	}
	for i := range v.Len() {
		out = append(out, field{fmt.Sprint("value ", i+1), v.Index(i)})
	}
	return out
}

func isBytes(t reflect.Type) bool { return t.Elem().Kind() == reflect.Uint8 }

func value(v reflect.Value) (b []byte, err error) {
	switch k := v.Kind(); {
	case k == reflect.String:
		return []byte(v.String()), checkText(v.String())
	case k == reflect.Uint64:
		return binary.BigEndian.AppendUint64(nil, v.Uint()), nil
	case k == reflect.Bool && v.Bool():
		return []byte("yes"), nil
	case k == reflect.Bool:
		return []byte("no"), nil
	case (k == reflect.Array || k == reflect.Slice) && isBytes(v.Type()):
		b = make([]byte, v.Len())
		reflect.Copy(reflect.ValueOf(b), v)
		return b, checkBytes(b, k == reflect.Array)
	case k == reflect.Slice || k == reflect.Pointer:
		return appendList(nil, items(v))
	case k == reflect.Struct:
		return appendList(nil, fields(v))
	}
	panic("text: no form for " + v.Type().String()) // a mistake in labels.go
}

func checkText(s string) error {
	switch {
	case s == "":
		return errors.New("empty")
	case !isNFC(s):
		return errors.New("not UTF-8 in Unicode form NFC")
	}
	return nil
}

func checkBytes(b []byte, fixed bool) error {
	if len(b) == 0 {
		return errors.New("empty")
	}
	// A forgotten ID, hash or key is zero in Go. It must never be signed.
	if fixed && len(bytes.TrimLeft(b, "\x00")) == 0 {
		return errors.New("missing")
	}
	return nil
}

// split takes a list apart.
func split(b []byte) (out [][]byte, err error) {
	if len(b) < 2 {
		return nil, errors.New("cut off")
	}
	n := binary.BigEndian.Uint16(b)
	b = b[2:]
	for range n {
		if len(b) < 4 {
			return nil, errors.New("cut off")
		}
		l := binary.BigEndian.Uint32(b)
		if b = b[4:]; l > maxField {
			return nil, fmt.Errorf("longer than %d bytes", maxField)
		}
		if uint64(l) > uint64(len(b)) {
			return nil, errors.New("cut off")
		}
		out, b = append(out, b[:l]), b[l:]
	}
	if len(b) != 0 {
		return nil, errors.New("bytes behind the end")
	}
	return out, nil
}

func readList(b []byte, list []field) error {
	parts, err := split(b)
	if err != nil {
		return err
	}
	if len(parts) != len(list) {
		return fmt.Errorf("%d fields, expected %d", len(parts), len(list))
	}
	for i, f := range list {
		if err := readValue(parts[i], f.value); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	return nil
}

func readValue(b []byte, v reflect.Value) error {
	switch k := v.Kind(); {
	case k == reflect.String:
		v.SetString(string(b))
		return checkText(v.String())
	case k == reflect.Uint64:
		if len(b) != 8 {
			return errors.New("wrong length")
		}
		v.SetUint(binary.BigEndian.Uint64(b))
		return nil
	case k == reflect.Bool:
		v.SetBool(string(b) == "yes")
		if s := string(b); s != "yes" && s != "no" {
			return errors.New("neither yes nor no")
		}
		return nil
	case (k == reflect.Array || k == reflect.Slice) && isBytes(v.Type()):
		if k == reflect.Slice {
			v.SetBytes(bytes.Clone(b))
		} else if reflect.Copy(v, reflect.ValueOf(b)); len(b) != v.Len() {
			return errors.New("wrong length")
		}
		return checkBytes(b, k == reflect.Array)
	case k == reflect.Slice || k == reflect.Pointer:
		parts, err := split(b)
		if err != nil {
			return err
		}
		if k == reflect.Pointer && len(parts) > 1 {
			return errors.New("more than one value")
		}
		for i, p := range parts {
			e := reflect.New(v.Type().Elem())
			if err := readValue(p, e.Elem()); err != nil {
				return fmt.Errorf("value %d: %w", i+1, err)
			}
			if k == reflect.Pointer {
				v.Set(e)
			} else {
				v.Set(reflect.Append(v, e.Elem()))
			}
		}
		return nil
	case k == reflect.Struct:
		return readList(b, fields(v))
	}
	panic("text: no form for " + v.Type().String()) // a mistake in labels.go
}
