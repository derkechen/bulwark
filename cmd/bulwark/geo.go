// geo 子命令：离线查询 IP 归属地 / 手动更新 xdb 数据库
// 复用 internal/geo 引擎，与守护进程使用同一份 xdb 数据，不依赖运行中的服务
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/derkechen/bulwark/internal/config"
	"github.com/derkechen/bulwark/internal/deploy"
	"github.com/derkechen/bulwark/internal/geo"
)

// runGeoCmd 处理 geo 子命令
//
//	bulwark geo <ip> [ip...]   查询一个或多个 IP 的归属地
//	bulwark geo refresh        下载并更新 xdb 数据库
func runGeoCmd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: bulwark geo <ip> [ip...]   # 查询归属地")
		fmt.Fprintln(os.Stderr, "      bulwark geo refresh         # 更新 xdb 数据库")
		os.Exit(1)
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 配置加载失败: %v\n", err)
		os.Exit(1)
	}

	// 解析 xdb 路径（配置优先，否则部署默认目录）
	geoDir := cfg.Geo.DataDir
	if geoDir == "" {
		geoDir = deploy.GeoDir()
	}
	xdbPath := geo.DefaultXdbPath(geoDir)

	// CLI 查询静默运行，仅在出错时打印引擎日志
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	eng, err := geo.NewEngine(geo.Config{
		XdbPath:   xdbPath,
		Logger:    logger,
		UpdateURL: cfg.Geo.AutoUpdate.CustomURL,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 地域引擎初始化失败: %v\n", err)
		os.Exit(1)
	}
	defer eng.Close()

	// refresh：手动下载并热替换 xdb
	if args[0] == "refresh" {
		if dir := filepath.Dir(xdbPath); dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "[错误] 创建数据目录失败: %v\n", err)
				os.Exit(1)
			}
		}
		fmt.Println("[磐盾] 正在更新 xdb 数据库...")
		if err := eng.Refresh(context.Background(), ""); err != nil {
			fmt.Fprintf(os.Stderr, "[错误] xdb 更新失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[磐盾] xdb 已更新: %s\n", xdbPath)
		return
	}

	// 查询模式：xdb 必须已加载
	if !eng.Available() {
		fmt.Fprintf(os.Stderr, "[错误] xdb 数据库未加载（%s 不存在）\n", xdbPath)
		fmt.Fprintln(os.Stderr, "      请先执行: bulwark geo refresh")
		os.Exit(1)
	}

	for _, ip := range args {
		region := eng.Lookup(strings.TrimSpace(ip))
		if region == nil {
			fmt.Printf("%-18s 未知（内网地址或无记录）\n", ip)
			continue
		}
		fmt.Printf("%-18s %s\n", ip, formatRegion(region))
	}
}

// formatRegion 将归属地各字段拼为可读串（过滤 xdb 的空占位 "0"）
func formatRegion(r *geo.Region) string {
	parts := make([]string, 0, 5)
	for _, p := range []string{r.Country, r.Region, r.Province, r.City, r.ISP} {
		if p != "" && p != "0" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return "未知"
	}
	return strings.Join(parts, " ")
}
