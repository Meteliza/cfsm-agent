//go:build linux

package cfprobe

import (
	"os"
	"path/filepath"
	"testing"
)

func writeCgroupFiles(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldRoot, oldSelf := cgroupRoot, cgroupSelfFile
	cgroupRoot, cgroupSelfFile = dir, filepath.Join(dir, "missing")
	t.Cleanup(func() { cgroupRoot, cgroupSelfFile = oldRoot, oldSelf })
}

func TestCgroupDirHostNamespace(t *testing.T) {
	writeCgroupFiles(t, nil)
	sub := filepath.Join(cgroupRoot, "system.slice", "docker-abc.scope")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "memory.current"), []byte("1048576"), 0o644); err != nil {
		t.Fatal(err)
	}
	cgroupSelfFile = filepath.Join(t.TempDir(), "cgroup")
	if err := os.WriteFile(cgroupSelfFile, []byte("0::/system.slice/docker-abc.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, ok := cgroupUint("memory.current"); !ok || got != 1048576 {
		t.Fatalf("got %d ok=%v", got, ok)
	}
	if err := os.WriteFile(cgroupSelfFile, []byte("0::/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if cgroupDir() != cgroupRoot {
		t.Fatalf("private namespace: got %s", cgroupDir())
	}
}

func TestApplyCgroupMemoryUnlimitedSwap(t *testing.T) {
	writeCgroupFiles(t, map[string]string{"memory.current": "1048576", "memory.swap.max": "max", "memory.swap.current": "2097152"})
	mem := MemoryStats{SwapTotalMB: 4096, SwapUsedMB: 1000}
	applyCgroupMemory(&mem, containerMetricsConfig{Enabled: true})
	if mem.SwapTotalMB != 4096 || mem.SwapUsedMB != 2 {
		t.Fatalf("got %+v", mem)
	}
}

func TestApplyCgroupMemory(t *testing.T) {
	writeCgroupFiles(t, map[string]string{
		"memory.current":      "34603008\n",
		"memory.stat":         "anon 17342464\ninactive_file 2621440\nactive_file 12288\n",
		"memory.max":          "371404800\n",
		"memory.swap.max":     "268435456\n",
		"memory.swap.current": "1048576\n",
	})
	mem := MemoryStats{MemTotalMB: 64000, MemUsedMB: 30000}
	if !applyCgroupMemory(&mem, containerMetricsConfig{Enabled: true}) {
		t.Fatal("expected cgroup memory")
	}
	if mem.MemUsedMB != 30 || mem.MemTotalMB != 354 || mem.SwapTotalMB != 256 || mem.SwapUsedMB != 1 {
		t.Fatalf("got %+v", mem)
	}
	applyCgroupMemory(&mem, containerMetricsConfig{Enabled: true, MemTotalMB: 308})
	if mem.MemTotalMB != 308 {
		t.Fatalf("MEM_TOTAL_MB override: got %d", mem.MemTotalMB)
	}
}

func TestApplyCgroupMemoryUnlimited(t *testing.T) {
	writeCgroupFiles(t, map[string]string{"memory.current": "1048576", "memory.max": "max"})
	mem := MemoryStats{MemTotalMB: 64000}
	applyCgroupMemory(&mem, containerMetricsConfig{Enabled: true})
	if mem.MemTotalMB != 64000 || mem.MemUsedMB != 1 {
		t.Fatalf("got %+v", mem)
	}
}

func TestApplyCgroupMemoryMissing(t *testing.T) {
	writeCgroupFiles(t, nil)
	mem := MemoryStats{MemTotalMB: 64000, MemUsedMB: 100}
	if applyCgroupMemory(&mem, containerMetricsConfig{Enabled: true}) || mem.MemUsedMB != 100 {
		t.Fatalf("got %+v", mem)
	}
}

func TestCgroupCPULimit(t *testing.T) {
	writeCgroupFiles(t, map[string]string{"cpu.max": "25000 100000\n"})
	if got := cgroupCPULimit(); got != 0.25 {
		t.Fatalf("got %v", got)
	}
}

func TestApplyCgroupCPUInfo(t *testing.T) {
	writeCgroupFiles(t, map[string]string{"cpu.max": "25000 100000\n"})
	stats := BasicStats{CPUInfo: "Intel Xeon", CPUCores: 8}
	applyCgroupCPUInfo(&stats)
	if stats.CPUCores != 1 || stats.CPUInfo != "Intel Xeon (quota 0.25 CPU)" {
		t.Fatalf("got %+v", stats)
	}

	writeCgroupFiles(t, map[string]string{"cpu.max": "max 100000\n"})
	stats = BasicStats{CPUInfo: "Intel Xeon", CPUCores: 8}
	applyCgroupCPUInfo(&stats)
	if stats.CPUCores != 8 || stats.CPUInfo != "Intel Xeon" {
		t.Fatalf("unlimited: got %+v", stats)
	}
}

func TestReadCgroupIOCounters(t *testing.T) {
	writeCgroupFiles(t, map[string]string{
		"io.stat": "8:0 rbytes=12288 wbytes=4096 rios=1 wios=2 dbytes=0 dios=0\n8:16 rbytes=1 wbytes=1 rios=1 wios=1\n",
	})
	got, ok := readCgroupIOCounters()
	if !ok || got.ReadBytes != 12289 || got.WriteBytes != 4097 || got.ReadOps != 2 || got.WriteOps != 3 || got.DeviceCount != 2 {
		t.Fatalf("got %+v ok=%v", got, ok)
	}
}

func TestDirApparentSizeCountsHardLinksOnce(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	if err := os.WriteFile(a, make([]byte, 3000), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, filepath.Join(dir, "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a, filepath.Join(dir, "c")); err != nil {
		t.Fatal(err)
	}
	if got := dirApparentSize(dir); got != 3000 {
		t.Fatalf("got %d", got)
	}
}

func TestApplyContainerDisk(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), make([]byte, 3<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	stats := BasicStats{DiskTotalMB: 100000, DiskUsedMB: 50000}
	applyContainerDisk(&stats, containerMetricsConfig{Enabled: true, DiskPath: dir, DiskTotalMB: 716})
	if stats.DiskUsedMB != 3 || stats.DiskTotalMB != 716 {
		t.Fatalf("got %+v", stats)
	}
}

func TestContainerMetricsConfigRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.conf")
	cfg := defaultConfig()
	cfg.Secret, cfg.WorkerURL = "s", "https://example.com/update"
	cfg.CgroupMode, cfg.MemTotalMB, cfg.DiskPath, cfg.DiskTotalMB = true, 308, "/home/container", 716
	if err := writeConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.CgroupMode || got.MemTotalMB != 308 || got.DiskPath != "/home/container" || got.DiskTotalMB != 716 {
		t.Fatalf("got %+v", got)
	}
}
