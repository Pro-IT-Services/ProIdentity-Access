package local

import (
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// LimitMemory makes Go clean up in time before the limit of the unit or the container, where
// the kernel would end the program. It returns this limit, or 0 without one. It has to be
// called before the program locks itself.
func LimitMemory() uint64 {
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0
	}
	return limitMemory(string(group), "/sys/fs/cgroup")
}

func limitMemory(group, root string) uint64 {
	path, ok := strings.CutPrefix(strings.TrimSpace(group), "0::")
	if !ok {
		return 0 // not only the present kind of groups, as on very old systems
	}
	b, err := os.ReadFile(root + path + "/memory.max")
	if err != nil {
		return 0
	}
	limit, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 63)
	if err != nil || limit > math.MaxInt64/10 {
		return 0 // "max"
	}
	debug.SetMemoryLimit(int64(limit / 10 * 9))
	return limit
}
