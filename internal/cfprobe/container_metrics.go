package cfprobe

import "sync/atomic"

// containerMetricsConfig switches CPU/memory/disk collection from host-wide
// values to the limits of the container (cgroup v2) the probe runs in.
type containerMetricsConfig struct {
	Enabled     bool
	MemTotalMB  uint64
	DiskPath    string
	DiskTotalMB uint64
}

var containerMetrics atomic.Pointer[containerMetricsConfig]

func setContainerMetrics(cfg Config) {
	containerMetrics.Store(&containerMetricsConfig{
		Enabled:     cfg.CgroupMode,
		MemTotalMB:  cfg.MemTotalMB,
		DiskPath:    cfg.DiskPath,
		DiskTotalMB: cfg.DiskTotalMB,
	})
}

func currentContainerMetrics() containerMetricsConfig {
	if c := containerMetrics.Load(); c != nil {
		return *c
	}
	return containerMetricsConfig{}
}
