//go:build linux

package cfprobe

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var cgroupRoot = "/sys/fs/cgroup"

func cgroupFile(name string) string {
	return readSmallFile(filepath.Join(cgroupRoot, name))
}

// cgroupUint returns false for missing files and for "max" (no limit).
func cgroupUint(name string) (uint64, bool) {
	n, err := strconv.ParseUint(cgroupFile(name), 10, 64)
	return n, err == nil
}

func cgroupKeyed(name string) map[string]uint64 {
	out := map[string]uint64{}
	_ = scanFile(filepath.Join(cgroupRoot, name), func(line string) {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			if n, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				out[fields[0]] = n
			}
		}
	})
	return out
}

// applyCgroupMemory mirrors `docker stats`: memory.current minus inactive_file.
func applyCgroupMemory(mem *MemoryStats, cfg containerMetricsConfig) bool {
	current, ok := cgroupUint("memory.current")
	if !ok {
		return false
	}
	if inactive := cgroupKeyed("memory.stat")["inactive_file"]; inactive < current {
		current -= inactive
	}
	mem.MemUsedMB = current >> 20
	if cfg.MemTotalMB > 0 {
		mem.MemTotalMB = cfg.MemTotalMB
	} else if limit, ok := cgroupUint("memory.max"); ok {
		mem.MemTotalMB = limit >> 20
	}
	if limit, ok := cgroupUint("memory.swap.max"); ok {
		mem.SwapTotalMB = limit >> 20
		used, _ := cgroupUint("memory.swap.current")
		mem.SwapUsedMB = used >> 20
	}
	return true
}

func cgroupCPULimit() float64 {
	fields := strings.Fields(cgroupFile("cpu.max"))
	if len(fields) == 2 && fields[0] != "max" {
		quota, err1 := strconv.ParseFloat(fields[0], 64)
		period, err2 := strconv.ParseFloat(fields[1], 64)
		if err1 == nil && err2 == nil && quota > 0 && period > 0 {
			return quota / period
		}
	}
	return float64(runtime.NumCPU())
}

var (
	cgroupCPUPrevUsage uint64
	cgroupCPUPrevAt    time.Time
)

// readCgroupCPUPercent reports usage as a percentage of the CPU quota
// (cpu.max), so 100% means the container is using its whole allocation.
func readCgroupCPUPercent() (float64, bool) {
	usage, ok := cgroupKeyed("cpu.stat")["usage_usec"]
	if !ok {
		return 0, false
	}
	now := time.Now()
	prevUsage, prevAt := cgroupCPUPrevUsage, cgroupCPUPrevAt
	cgroupCPUPrevUsage, cgroupCPUPrevAt = usage, now
	if prevAt.IsZero() || usage < prevUsage {
		return 0, false
	}
	wall := now.Sub(prevAt).Microseconds()
	if wall <= 0 {
		return 0, false
	}
	pct := float64(usage-prevUsage) / (float64(wall) * cgroupCPULimit()) * 100
	if pct > 100 {
		pct = 100
	}
	return pct, true
}

func readCgroupIOCounters() (DiskIOCounters, bool) {
	var total DiskIOCounters
	var devices []string
	err := scanFile(filepath.Join(cgroupRoot, "io.stat"), func(line string) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return
		}
		devices = append(devices, fields[0])
		for _, kv := range fields[1:] {
			k, v, _ := strings.Cut(kv, "=")
			n, _ := strconv.ParseUint(v, 10, 64)
			switch k {
			case "rbytes":
				total.ReadBytes += n
			case "wbytes":
				total.WriteBytes += n
			case "rios":
				total.ReadOps += n
			case "wios":
				total.WriteOps += n
			}
		}
	})
	if err != nil {
		return DiskIOCounters{}, false
	}
	total.DeviceCount = len(devices)
	total.Fingerprint = "cgroup:" + strings.Join(devices, ",")
	return total, true
}

func containerDiskPath(cfg containerMetricsConfig) string {
	if cfg.DiskPath != "" {
		return cfg.DiskPath
	}
	if st, err := os.Stat("/home/container"); err == nil && st.IsDir() {
		return "/home/container"
	}
	return "/"
}

// dirApparentSize sums file sizes under root (hard links counted once),
// which is how Pterodactyl Wings measures a server's disk usage.
func dirApparentSize(root string) uint64 {
	var total uint64
	seen := map[[2]uint64]bool{}
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
			key := [2]uint64{uint64(st.Dev), st.Ino}
			if seen[key] {
				return nil
			}
			seen[key] = true
		}
		total += uint64(info.Size())
		return nil
	})
	return total
}

func applyContainerDisk(stats *BasicStats, cfg containerMetricsConfig) {
	path := containerDiskPath(cfg)
	stats.DiskUsedMB = dirApparentSize(path) >> 20
	if cfg.DiskTotalMB > 0 {
		stats.DiskTotalMB = cfg.DiskTotalMB
		return
	}
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) == nil {
		stats.DiskTotalMB = st.Blocks * uint64(st.Bsize) >> 20
	}
}
