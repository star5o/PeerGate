//go:build !windows

package main

import "os"

func isPrivileged() bool {
	return os.Geteuid() == 0
}

func daemonHint() string {
	return "未检测到后台守护进程：运行 sudo peergate service install 安装开机自启系统服务（或临时运行 sudo peergate daemon）"
}
