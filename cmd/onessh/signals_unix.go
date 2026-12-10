//go:build !windows

package main

import (
	"os"
	"syscall"
)

// shutdownSignals 是触发优雅停机的信号：Ctrl-C 与容器编排下发的 SIGTERM。
// docker stop 默认发 SIGTERM，没有它就只能等 10 秒被 SIGKILL 杀掉。
func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}
