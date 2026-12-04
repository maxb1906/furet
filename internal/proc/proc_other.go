//go:build !windows

package proc

import (
	"os"
	"path/filepath"
	"strconv"
)

// List lit /proc/<pid>/exe (Linux ; vide ailleurs).
func List() ([]Image, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []Image
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		p, err := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		if err != nil || p == "" {
			continue
		}
		out = append(out, Image{PID: uint32(pid), Name: filepath.Base(p), Path: p})
	}
	return out, nil
}

// Background : sans effet hors Windows.
func Background() error { return nil }
