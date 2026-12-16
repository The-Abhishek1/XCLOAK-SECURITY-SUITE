//go:build !windows

package agent

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

func readDriverInventory() ([]driverInventoryRecord, error) {
	file, err := os.Open("/proc/modules")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const limit = 4 << 20
	bounded := &io.LimitedReader{R: file, N: limit + 1}
	rows, err := parseLinuxModules(bounded)
	if bounded.N == 0 {
		return nil, errors.New("kernel module list exceeded the output limit")
	}
	return rows, err
}

func parseLinuxModules(reader io.Reader) ([]driverInventoryRecord, error) {
	rows := []driverInventoryRecord{}
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 6 {
			return nil, errors.New("invalid kernel module record")
		}
		size, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || size < 0 {
			return nil, errors.New("invalid kernel module size")
		}
		usedBy := strings.TrimSuffix(fields[3], ",")
		if usedBy == "-" {
			usedBy = ""
		}
		rows = append(rows, driverInventoryRecord{
			Name: fields[0], SizeBytes: &size, UsedBy: usedBy, State: strings.ToLower(fields[4]),
		})
	}
	return rows, scanner.Err()
}
