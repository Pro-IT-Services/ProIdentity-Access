package clock

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var queryInterruptTime = windows.NewLazySystemDLL("kernelbase.dll").NewProc("QueryInterruptTime")

func now() time.Duration {
	var t uint64 // units of 100 ns
	queryInterruptTime.Call(uintptr(unsafe.Pointer(&t)))
	return time.Duration(t * 100)
}
