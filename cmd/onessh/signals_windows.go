//go:build windows

package main

import "os"

// shutdownSignals 在 Windows 上只认 Ctrl-C：Windows 没有 SIGTERM 这个可投递的信号。
func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}
