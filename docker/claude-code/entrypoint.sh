#!/usr/bin/env bash
set -euo pipefail

# 启动前强校验：容器内必须配置代理且代理可达，防止直连泄露
if [[ -z "${HTTPS_PROXY:-}" ]]; then
  echo "[claude-iso] 拒绝启动：未检测到 HTTPS_PROXY 环境变量。" >&2
  exit 2
fi

expected_ips_csv="${CLAUDE_ISO_EXPECTED_IPS:-${CLAUDE_ISO_EXPECTED_IP:-}}"
if [[ -n "${expected_ips_csv}" ]]; then
  trace_out="$(curl -fsS --max-time 12 --proxy "${HTTPS_PROXY}" https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true)"
  actual_ip="$(printf '%s\n' "${trace_out}" | awk -F= '$1=="ip"{print $2}' | tr -d '\r')"
  if [[ -z "${actual_ip}" ]]; then
    echo "[claude-iso] 拒绝启动：容器内无法经由代理 ${HTTPS_PROXY} 访问 Cloudflare Trace。" >&2
    exit 3
  fi
  if [[ ",${expected_ips_csv}," != *",${actual_ip},"* ]]; then
    echo "[claude-iso] 拒绝启动：容器出口 IP (${actual_ip}) 与锁死 IP (${expected_ips_csv}) 不一致。" >&2
    exit 4
  fi
  echo "[claude-iso] 容器出口校验通过：IP=${actual_ip} | TZ=${TZ:-unset} | LANG=${LANG:-unset}"
fi

exec "$@"
