//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"golang.org/x/sys/windows/registry"
)

const removableDisksPolicyKey = `Software\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`
const removableDisksOwnershipKey = `Software\XCloak\DesktopPolicy`
const denyWriteValue = "Deny_Write"
const ownedWriteValue = "OwnsRemovableDiskDenyWrite"

type windowsRemovableDisks struct{}

func applyDesktopPolicy(mode string, optedIn, secure bool) (string, error) {
	return reconcileRemovableDiskPolicy(mode, optedIn, secure, windowsRemovableDisks{})
}

func (windowsRemovableDisks) read() (uint64, bool, error) {
	return readPolicyDWORD(registry.LOCAL_MACHINE, removableDisksPolicyKey, denyWriteValue)
}

func (windowsRemovableDisks) owned() (bool, error) {
	value, present, err := readPolicyDWORD(registry.LOCAL_MACHINE, removableDisksOwnershipKey, ownedWriteValue)
	return present && value == 1, err
}

func (windowsRemovableDisks) setOwned(owned bool) error {
	if !owned {
		return removePolicyDWORD(registry.LOCAL_MACHINE, removableDisksOwnershipKey, ownedWriteValue)
	}
	return setPolicyDWORD(registry.LOCAL_MACHINE, removableDisksOwnershipKey, ownedWriteValue)
}

func (windowsRemovableDisks) deny() error {
	return setPolicyDWORD(registry.LOCAL_MACHINE, removableDisksPolicyKey, denyWriteValue)
}

func (windowsRemovableDisks) clear() error {
	return removePolicyDWORD(registry.LOCAL_MACHINE, removableDisksPolicyKey, denyWriteValue)
}

func readPolicyDWORD(root registry.Key, path, name string) (uint64, bool, error) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer key.Close()
	value, kind, err := key.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err == nil && kind != registry.DWORD {
		return 0, false, fmt.Errorf("%s is not a DWORD", name)
	}
	return value, true, err
}

func setPolicyDWORD(root registry.Key, path, name string) error {
	key, _, err := registry.CreateKey(root, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetDWordValue(name, 1)
}

func removePolicyDWORD(root registry.Key, path, name string) error {
	key, err := registry.OpenKey(root, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close()
	if err := key.DeleteValue(name); !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func readDesktopUSBDevices() ([]desktopUSBDevice, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	const query = `$disks = @(Get-Disk -ErrorAction Stop | Where-Object { $_.BusType -eq 'USB' } | Select-Object Number,FriendlyName,Path); ConvertTo-Json -InputObject $disks -Compress`
	output, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query).Output()
	if err != nil {
		return nil, err
	}
	var disks []struct {
		Number       int
		FriendlyName string
		Path         string
	}
	if err := json.Unmarshal(output, &disks); err != nil {
		return nil, err
	}
	devices := make([]desktopUSBDevice, 0, len(disks))
	for _, disk := range disks {
		devices = append(devices, desktopUSBEntry(fmt.Sprintf("%d:%s", disk.Number, disk.Path), disk.FriendlyName))
	}
	return devices, nil
}
