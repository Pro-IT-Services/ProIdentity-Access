//go:build !windows && !darwin

package browse

import "errors"

// Window: there is none on this system.
type Window struct{}

func Open(Begin) (*Window, error)   { return nil, errors.New("this system has no window for pages") }
func (*Window) Tell(Order) error    { return nil }
func (*Window) Next() (News, error) { return News{}, errors.New("no window") }
func (*Window) Close()              {}
func (*Window) Dir() string         { return "" }
func Main()                         {}
func Possible() bool                { return false }
