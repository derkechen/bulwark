# 磐盾（Bulwark）构建脚本
# 常用目标：make build / make test / make release / make docker
# 说明：交叉编译固定 CGO_ENABLED=0，产物为静态二进制，可直接部署。

BINARY  := bulwark
PKG     := ./cmd/bulwark
VERSION := $(shell cat VERSION 2>/dev/null || echo dev)
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
GOFLAGS := -trimpath
DIST    := dist
IMAGE   := ghcr.io/derkechen/bulwark

# 交叉编译发布目标平台
PLATFORMS := linux/amd64 linux/arm64

.PHONY: all build test vet fmt tidy coverage bench compress release docker docker-multi clean help

all: build

## build: 编译当前平台二进制到 bin/
build:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

## test: 运行全部单元测试（竞态检测）
test:
	go test -race -count=1 ./...

## vet: 以 Linux 为目标做静态检查（含平台专用代码）
vet:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./...

## fmt: 格式化全部 Go 源码
fmt:
	gofmt -w -s .

## tidy: 整理 go.mod / go.sum
tidy:
	go mod tidy

## coverage: 生成测试覆盖率报告
coverage:
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

## bench: 引擎性能基准测试
bench:
	go test -bench=. -benchmem ./internal/engine/...

## compress: UPX 压缩二进制（体积约减 60%）
compress: build
	upx --best --lzma bin/$(BINARY)

## release: 交叉编译多平台发布产物到 dist/
release:
	@mkdir -p $(DIST)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo ">> 构建 $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch \
			go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(DIST)/$(BINARY)-$$os-$$arch $(PKG); \
	done

## docker: 构建本地 Docker 镜像（同时打本地名与 GHCR 名，便于 docker-compose 直接引用）
docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
		-t $(BINARY):$(VERSION) -t $(BINARY):latest \
		-t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

## docker-multi: 多架构镜像构建并推送到 GHCR（需先 docker login ghcr.io；多平台无法 --load 到本地）
docker-multi:
	docker buildx build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
		--platform linux/amd64,linux/arm64 \
		-t $(IMAGE):$(VERSION) -t $(IMAGE):latest --push .

## clean: 清理构建产物
clean:
	rm -rf bin $(DIST) coverage.out coverage.html

## help: 显示可用目标
help:
	@echo "可用目标: build test vet fmt tidy coverage bench compress release docker docker-multi clean"
