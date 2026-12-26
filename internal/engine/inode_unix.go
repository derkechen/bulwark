//go:build !windows

// 文件标识（inode）获取 —— Unix 实现
// inode 用于判断日志文件是否被替换（轮转 create 模式），从而决定游标能否续读

package engine

import (
	"os"
	"syscall"
)

// getInode 获取文件 inode 号（Linux / Unix）
// info 由 os.Stat / file.Stat 返回，其 Sys() 为 *syscall.Stat_t
func getInode(_ string, info os.FileInfo) uint64 {
	if info == nil {
		return 0
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Ino
	}
	return 0
}
