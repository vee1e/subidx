//go:build !unix

package store

func safeMaxOpenFiles(want int) int {
	return want
}
