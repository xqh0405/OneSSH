FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /src/web
COPY web/package*.json ./
RUN if [ -f package.json ]; then npm ci; fi
COPY web/ ./
RUN if [ -f package.json ]; then npm run build; else mkdir -p dist && printf '<!doctype html><title>OneSSH</title>' > dist/index.html; fi

FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine AS build
WORKDIR /src
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
# 模块源默认与官方一致；国内网络构建时传 --build-arg GOPROXY=https://goproxy.cn,direct，
# 否则 go mod download 会卡在 proxy.golang.org 上直到超时。
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=0 go run ./internal/searchx/helper/genassets
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/onessh ./cmd/onessh

FROM alpine:3.22
LABEL org.opencontainers.image.source="https://github.com/Lynricsy/OneSSH" \
      org.opencontainers.image.description="Centralized SSH gateway with WebUI and MCP"
# su-exec 只用于入口脚本降权；onessh 用户拿固定 uid，数据卷属主可预期。
RUN apk add --no-cache ca-certificates tzdata su-exec \
 && addgroup -g 10001 onessh \
 && adduser -u 10001 -G onessh -H -D -s /sbin/nologin onessh \
 && mkdir -p /data \
 && chown onessh:onessh /data
COPY --from=build /out/onessh /usr/local/bin/onessh
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh
VOLUME ["/data"]
EXPOSE 8866
# 不写 USER：升级上来的数据卷属主是 root，非 root 进程打不开库。
# 入口脚本会先交接数据目录、再 exec su-exec 成 onessh，应用进程始终是非 root。
ENTRYPOINT ["docker-entrypoint.sh"]
