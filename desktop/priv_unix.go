//go:build !windows

package main

import "os"

func isPrivileged() bool {
	return os.Geteuid() == 0
}

func daemonHint() string {
	return "后台服务未启动：点击「连接」将弹出系统管理员密码/触控 ID 窗口一键安装（仅首次需要，之后自动免密）"
}
