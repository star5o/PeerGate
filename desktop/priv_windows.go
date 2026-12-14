//go:build windows

package main

import "golang.org/x/sys/windows"

func isPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func daemonHint() string {
	return "后台服务未启动：点击「连接」将弹出 Windows UAC 窗口一键安装后台服务（仅首次需要）"
}
