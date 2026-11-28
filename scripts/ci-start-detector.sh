#!/usr/bin/env bash
# 在 CI 里单独启动雷池 detector（snserver），让它在 TCP 8000 上提供 T1K 服务。
#
# 镜像原本的入口脚本最后会 exec koopa（进程管理器），koopa 拉不到 safeline-mgt
# 的配置就会退出；这里把最后一步换成直接运行 snserver。默认配置监听的是 unix socket，
# 通过 /resources/detector/detector.yml 覆盖成 TCP。
#
# 单独运行的 detector 没有检测策略（策略由 safeline-mgt 推送），不识别任何攻击，
# 所以只能用来验证 T1K 往返。
#
# 用法：ci-start-detector.sh [容器名] [宿主机端口]
# 环境变量：DETECTOR_IMAGE（默认 chaitin/safeline-detector-g:9.4.7，仅 amd64）
set -euo pipefail

name="${1:-safeline-detector}"
port="${2:-8000}"
image="${DETECTOR_IMAGE:-chaitin/safeline-detector-g:9.4.7}"

# 下面这段在容器里执行。
read -r -d '' bootstrap <<'EOF' || true
set -e
mkdir -p /resources/detector
printf 'bind_addr: 0.0.0.0\nlisten_port: 8000\n' > /resources/detector/detector.yml
sed 's|^exec .*koopa.*$|cd /detector \&\& exec /detector/snserver -c /detector/detector.yml|' \
    /detector/entrypoint.sh > /tmp/entrypoint-snserver.sh
grep -q 'exec /detector/snserver' /tmp/entrypoint-snserver.sh || {
    echo "entrypoint.sh no longer ends with 'exec koopa'; update scripts/ci-start-detector.sh" >&2
    exit 1
}
exec bash /tmp/entrypoint-snserver.sh
EOF

docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" -p "127.0.0.1:${port}:8000" --entrypoint bash "$image" -c "$bootstrap" >/dev/null
echo "started ${image} as container '${name}', T1K on 127.0.0.1:${port}"
