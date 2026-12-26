#!/bin/sh
#==============================================================
# 磐盾（Bulwark）容器启动脚本
# 职责：初始化持久化目录 → 预置 xdb/配置/规则 → 检测宿主环境 → 启动 daemon
#==============================================================
set -e

BULWARK_BIN="/app/bulwark"
CONFIG_DIR="${BULWARK_CONFIG%/*}"          # /config
DATA_DIR="${BULWARK_DATA:-/data}"          # /data
GEO_DIR="${BULWARK_GEO:-/data/geo}"        # /data/geo
LOG_DIR="${BULWARK_LOGS:-/logs}"           # /logs
CONFIG_FILE="${BULWARK_CONFIG:-/config/config.yaml}"
RULES_FILE="${CONFIG_DIR}/rules.yaml"

echo "[磐盾] 容器启动初始化..."

# 1. 创建持久化目录
mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$GEO_DIR" "$DATA_DIR/backup" "$LOG_DIR" 2>/dev/null || true

# 2. 预置 ip2region 归属地数据库（镜像内置 → 数据卷，仅首次或更新时复制）
if [ -f "/app/geo/ip2region.xdb" ]; then
    cp -f /app/geo/ip2region.xdb "$GEO_DIR/ip2region.xdb"
    echo "[磐盾] 归属地数据库已就绪: $GEO_DIR/ip2region.xdb"
fi

# 3. 首次运行生成默认配置文件
if [ ! -f "$CONFIG_FILE" ]; then
    "$BULWARK_BIN" config init --output "$CONFIG_FILE"
    echo "[磐盾] 已生成默认配置: $CONFIG_FILE"
fi

# 4. 首次运行生成默认规则文件（config init 已将 rules.file 指向此路径）
if [ ! -f "$RULES_FILE" ]; then
    "$BULWARK_BIN" rules init --output "$RULES_FILE"
    echo "[磐盾] 已生成默认规则: $RULES_FILE"
fi

# 5. 检测宿主防火墙后端（nftables 优先，其次 iptables）
if command -v nft >/dev/null 2>&1; then
    echo "[磐盾] 防火墙后端: nftables"
elif command -v iptables >/dev/null 2>&1; then
    echo "[磐盾] 防火墙后端: iptables"
else
    echo "[磐盾][警告] 未检测到 nft/iptables，封禁功能可能不可用"
fi

# 6. 检测挂载的日志目录
if [ -d "$LOG_DIR" ]; then
    LOG_COUNT=$(find "$LOG_DIR" -type f -name '*.log' 2>/dev/null | wc -l | tr -d ' ')
    echo "[磐盾] 日志目录: $LOG_DIR (发现 ${LOG_COUNT} 个 .log 文件)"
fi

echo "[磐盾] 初始化完成，启动服务: $BULWARK_BIN $*"
# 7. 交棒给主进程（exec 保证信号正确传递给 daemon）
exec "$BULWARK_BIN" "$@"
