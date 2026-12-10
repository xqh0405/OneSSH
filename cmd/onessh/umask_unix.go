//go:build !windows

package main

import "syscall"

// restrictUmask 把新文件的默认权限收到 0600。
//
// 单靠逐个 chmod 是补不完的：SQLite 运行时会自己创建 -wal / -shm，job 日志、
// 上传临时文件也是运行时新建的，它们的权限都来自 umask。在进程入口收一次，
// 后续所有新建文件都自动是「仅属主可读写」，不用每加一处落盘就记得补一次 chmod。
func restrictUmask() {
	syscall.Umask(0o077)
}
