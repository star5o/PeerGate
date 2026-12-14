//go:build windows

package main

import "golang.org/x/sys/windows"

func isPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func daemonHint() string {
	return "未检测到后台守护进程，请以管理员身份运行 peergate daemon 或右键以管理员身份启动 PeerGate 桌面端"
}
