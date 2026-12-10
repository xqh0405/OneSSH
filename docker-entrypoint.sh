#!/bin/sh
# 降权入口：容器默认以 root 启动，仅为把数据目录交给 onessh，随后 exec 成非 root 进程。
#
# 不直接把 USER 写死成 onessh 的原因：升级上来的数据卷属主还是 root（老版本以 root 跑），
# 非 root 进程连 SQLite 都打不开。这里那条 chown 是升级路径的唯一保底。
# 想彻底非 root，可以 docker run --user 10001:10001，此时脚本什么都不做，直接执行二进制。
set -e

data_dir="${ONESSH_DATA_DIR:-/data}"

if [ "$(id -u)" = "0" ]; then
	mkdir -p "$data_dir"
	# 顶层目录属主已经是 onessh 就跳过递归 chown：artifact 多的时候它不该成为启动成本。
	# 老版本写的文件全是 root 所有，此时顶层目录也是 root，条件成立，一次改对。
	if [ "$(stat -c %u "$data_dir")" != "10001" ]; then
		chown -R onessh:onessh "$data_dir"
	fi
	exec su-exec onessh /usr/local/bin/onessh "$@"
fi

exec /usr/local/bin/onessh "$@"
