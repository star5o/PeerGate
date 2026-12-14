//go:build windows

package main

import "golang.org/x/sys/windows"

func isPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func daemonHint() string {
	return "未检测到后台守护进程：请以管理员身份运行 peergate service install 安装 Windows 系统服务（或运行 peergate daemon）"
}
