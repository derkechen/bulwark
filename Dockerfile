#==============================================================
# 磐盾（Bulwark）Docker 镜像 — 多阶段构建
# 阶段1 编译 Go 二进制(+UPX) → 阶段2 下载 ip2region xdb → 阶段3 极小运行镜像
# 目标体积：< 40 MiB（Alpine + nftables/iptables + UPX 二进制 + xdb）
#==============================================================

# === 阶段 1：编译 Go 二进制 ===
FROM golang:1.26-alpine AS builder
ARG VERSION=dev
ARG COMMIT=unknown
ARG TARGETARCH=amd64

RUN apk add --no-cache git upx
WORKDIR /src

# 依赖缓存层（充分利用 Docker 构建缓存）
COPY go.mod go.sum ./
RUN go mod download

# 复制源码并编译（静态链接，无 CGO）
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /bulwark ./cmd/bulwark

# UPX 压缩（best-effort：个别架构不支持时跳过，不阻断构建）
RUN upx --best --lzma /bulwark || echo "UPX 压缩跳过（当前架构不支持）"

# === 阶段 2：下载 ip2region 归属地数据库 ===
FROM alpine:3.20 AS geo-downloader
RUN apk add --no-cache curl
RUN mkdir -p /geo && \
    curl -fsSL -o /geo/ip2region.xdb \
      "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb"

# === 阶段 3：最终运行镜像 ===
FROM alpine:3.20

# 运行依赖：证书 + 时区 + 防火墙工具
RUN apk add --no-cache ca-certificates tzdata nftables iptables ip6tables \
    && rm -rf /var/cache/apk/*

# 创建专用用户（文件归属；实际操作防火墙仍需 NET_ADMIN 能力）
RUN addgroup -S bulwark && adduser -S bulwark -G bulwark

# 复制编译产物与预置数据库
COPY --from=builder /bulwark /app/bulwark
COPY --from=geo-downloader /geo/ /app/geo/
COPY docker/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh /app/bulwark

# 持久化挂载点
VOLUME ["/config", "/data", "/logs"]

# Web 面板端口
EXPOSE 9090

# 健康检查
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD /app/bulwark healthcheck || exit 1

# 环境变量默认值（强制 Docker 模式 + 各目录路径）
ENV TZ=Asia/Shanghai \
    BULWARK_DOCKER=1 \
    BULWARK_CONFIG=/config/config.yaml \
    BULWARK_DATA=/data \
    BULWARK_LOGS=/logs \
    BULWARK_GEO=/data/geo \
    BULWARK_WEB_LISTEN=0.0.0.0:9090

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["daemon"]
