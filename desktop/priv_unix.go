//go:build !windows

package main

import "os"

func isPrivileged() bool {
	return os.Geteuid() == 0
}

func daemonHint() string {
	return "未检测到后台守护进程，请在终端运行 sudo peergate daemon（或使用管理员权限启动桌面端）"
}
