//go:build linux

package agent

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func applyDesktopPolicy(mode string, _, _ bool) (string, error) {
	if mode == "monitor" {
		return "monitoring", nil
	}
	return "unsupported", nil
}

func readDesktopUSBDevices() ([]desktopUSBDevice, error) {
	return linuxUSBDevices("/sys/class/block")
}

func linuxUSBDevices(classPath string) ([]desktopUSBDevice, error) {
	entries, err := os.ReadDir(classPath)
	if err != nil {
		return nil, err
	}
	var devices []desktopUSBDevice
	for _, entry := range entries {
		path, err := filepath.EvalSymlinks(filepath.Join(classPath, entry.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		attributes, err := os.ReadFile(filepath.Join(path, "uevent"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !strings.Contains("\n"+string(attributes)+"\n", "\nDEVTYPE=disk\n") {
			continue
		}
		for ancestor := filepath.Dir(path); ancestor != filepath.Dir(ancestor); ancestor = filepath.Dir(ancestor) {
			if _, err := os.Stat(filepath.Join(ancestor, "idVendor")); errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, err
			}
			if _, err := os.Stat(filepath.Join(ancestor, "idProduct")); errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, err
			}
			label, _ := os.ReadFile(filepath.Join(path, "device", "model"))
			devices = append(devices, desktopUSBEntry(path, string(label)))
			break
		}
	}
	return devices, nil
}
