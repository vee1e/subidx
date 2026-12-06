//go:build unix

package store

import "syscall"

// safeMaxOpenFiles caps Pebble's table cache file limit below the process's
// soft RLIMIT_NOFILE so opening SSTables never starves sockets or WAL files.
func safeMaxOpenFiles(want int) int {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil || rl.Cur == 0 {
		return want
	}
	const reserve = 256
	if rl.Cur <= reserve+64 {
		return 64
	}
	capN := int(rl.Cur - reserve)
	if capN < want {
		return capN
	}
	return want
}
