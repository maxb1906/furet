//go:build windows

package proc

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// List énumère les processus (Toolhelp) et leur image (droits limités).
func List() ([]Image, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var out []Image
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if pe.ProcessID == 0 || pe.ProcessID == 4 {
			continue
		}
		img := Image{PID: pe.ProcessID, Name: windows.UTF16ToString(pe.ExeFile[:])}
		h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pe.ProcessID)
		if e == nil {
			buf := make([]uint16, windows.MAX_LONG_PATH)
			n := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
				img.Path = windows.UTF16ToString(buf[:n])
			}
			windows.CloseHandle(h)
		}
		out = append(out, img)
	}
	return out, nil
}

// Background passe le processus courant en priorité d'E/S et de CPU basse.
func Background() error {
	return windows.SetPriorityClass(windows.CurrentProcess(), 0x00100000) // PROCESS_MODE_BACKGROUND_BEGIN
}
