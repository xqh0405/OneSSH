//go:build windows

package main

// restrictUmask 在 Windows 上不做任何事：文件权限由 ACL 决定，没有 umask 这个机制。
// 容器镜像只发布 Linux 版本，Windows 原生二进制依赖目录 ACL。
func restrictUmask() {}
