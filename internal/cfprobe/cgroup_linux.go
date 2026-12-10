//go:build linux

package cfprobe

import (
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	cgroupRoot     = "/sys/fs/cgroup"
	cgroupSelfFile = "/proc/self/cgroup"
)

// cgroupDir is the probe's own cgroup. With a private cgroup namespace it is
// the mount root; with the host namespace it is the path in /proc/self/cgroup.
func cgroupDir() string {
	var rel string
	_ = scanFile(cgroupSelfFile, func(line string) {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			rel = p
		}
	})
	if rel != "" && rel != "/" {
		dir := filepath.Join(cgroupRoot, rel)
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	return cgroupRoot
}

func cgroupFile(name string) string {
	return readSmallFile(filepath.Join(cgroupDir(), name))
}

// cgroupUint returns false for missing files and for "max" (no limit).
func cgroupUint(name string) (uint64, bool) {
	n, err := strconv.ParseUint(cgroupFile(name), 10, 64)
	return n, err == nil
}

func cgroupKeyed(name string) map[string]uint64 {
	out := map[string]uint64{}
	_ = scanFile(filepath.Join(cgroupDir(), name), func(line string) {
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
	if used, ok := cgroupUint("memory.swap.current"); ok {
		mem.SwapUsedMB = used >> 20
		if limit, ok := cgroupUint("memory.swap.max"); ok {
			mem.SwapTotalMB = limit >> 20
		}
	}
	return true
}

// cgroupCPUQuota returns cpu.max as a number of CPUs (0.25 for "25000 100000").
func cgroupCPUQuota() (float64, bool) {
	fields := strings.Fields(cgroupFile("cpu.max"))
	if len(fields) == 2 && fields[0] != "max" {
		quota, err1 := strconv.ParseFloat(fields[0], 64)
		period, err2 := strconv.ParseFloat(fields[1], 64)
		if err1 == nil && err2 == nil && quota > 0 && period > 0 {
			return quota / period, true
		}
	}
	return 0, false
}

func cgroupCPULimit() float64 {
	if quota, ok := cgroupCPUQuota(); ok {
		return quota
	}
	return float64(runtime.NumCPU())
}

// applyCgroupCPUInfo reports the CPU quota instead of the host's core count.
// cpu_cores is an integer on the worker, so it is rounded up and the exact
// quota is appended to cpu_info.
func applyCgroupCPUInfo(stats *BasicStats) {
	quota, ok := cgroupCPUQuota()
	if !ok {
		return
	}
	if cores := int(math.Ceil(quota)); cores < stats.CPUCores {
		stats.CPUCores = cores
	}
	stats.CPUInfo = strings.TrimSpace(fmt.Sprintf("%s (quota %s CPU)", stats.CPUInfo, strconv.FormatFloat(quota, 'f', -1, 64)))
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
	err := scanFile(filepath.Join(cgroupDir(), "io.stat"), func(line string) {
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

// dirApparentSize sums file sizes under root (hard links counted once, other
// filesystems such as /proc skipped), which is how Pterodactyl Wings measures
// a server's disk usage.
func dirApparentSize(root string) uint64 {
	var total uint64
	var rootDev uint64
	if st, ok := statT(root); ok {
		rootDev = uint64(st.Dev)
	}
	seen := map[[2]uint64]bool{}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if st, ok := statT(path); ok && path != root && uint64(st.Dev) != rootDev {
				return filepath.SkipDir
			}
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

func statT(path string) (*syscall.Stat_t, bool) {
	var st syscall.Stat_t
	if syscall.Lstat(path, &st) != nil {
		return nil, false
	}
	return &st, true
}
