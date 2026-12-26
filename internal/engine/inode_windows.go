//go:build windows

// 文件标识（inode）获取 —— Windows 实现
// Windows 没有 inode，使用 NTFS 文件索引号（FileIndexHigh/Low）作为等价标识，
// 同样能在文件被替换（轮转 create 模式）后检测到标识变化。

package engine

import (
	"os"
	"syscall"
)

// getInode 获取文件唯一标识（Windows：卷内文件索引号）
// info 在 Windows 上的 Sys() 为 *syscall.Win32FileAttributeData，不含文件索引，
// 因此需要通过文件句柄调用 GetFileInformationByHandle 获取。
func getInode(path string, _ os.FileInfo) uint64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()

	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &fi); err != nil {
		return 0
	}
	return uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow)
}
