"""启动前出口 IP 防漏自检：Cloudflare Trace 锁死 + 住宅/机房纯净度体检 + 时区一致性 + Claude 连通测速。"""

from __future__ import annotations

import concurrent.futures
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any

from .config import AccountConfig, GlobalConfig
from .utils import (
    LauncherError,
    StateStore,
    check_claude_region_support,
    get_windows_timezone_iana,
    is_tcp_port_open,
    is_windows_tz_matching,
    now_iso,
)


class EgressVerificationError(LauncherError):
    """出口 IP 校验失败或 IP 漂移被拒绝启动。"""


@dataclass(frozen=True)
class IpPurityInfo:
    trust_score: int | None
    ip_type: str
    is_residential: bool | None
    is_datacenter: bool | None
    is_vpn: bool | None
    is_proxy: bool | None
    is_tor: bool | None
    is_abuser: bool | None
    asn: str | None
    org: str | None
    country: str | None
    city: str | None
    geo_timezone: str | None
    source: str | None = None
    grade: str | None = None
    is_dual_isp: bool | None = None
    sources_checked: int = 0
    country_consensus: str | None = None
    breakdown: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    account_id: str
    actual_ip: str | None
    expected_ips: tuple[str, ...]
    loc: str | None
    colo: str | None
    warp: str | None
    latency_ms: int | None
    trace_url: str | None
    reason: str
    tz_warning: str | None = None
    purity: IpPurityInfo | None = None
    services: dict[str, dict[str, Any]] | None = None

    def to_state_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked_at": now_iso(),
            "actual_ip": self.actual_ip,
            "expected_ips": list(self.expected_ips),
            "loc": self.loc,
            "colo": self.colo,
            "warp": self.warp,
            "latency_ms": self.latency_ms,
            "trace_url": self.trace_url,
            "reason": self.reason,
            "tz_warning": self.tz_warning,
            "purity": self.purity.to_dict() if self.purity else None,
            "services": self.services or {},
        }


def parse_cloudflare_trace(body: str) -> dict[str, str]:
    """解析 Cloudflare /cdn-cgi/trace 的 key=value 响应文本。"""
    parsed: dict[str, str] = {}
    for line in body.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        parsed[key.strip()] = value.strip()
    return parsed


class _StrictProxyHandler(urllib.request.ProxyHandler):
    """强制所有 HTTP/HTTPS 请求走指定代理，完全忽略系统 ProxyOverride / NO_PROXY 排除规则。"""

    def __init__(self, proxy_url: str) -> None:
        super().__init__({"http": proxy_url, "https": proxy_url})
        parsed = urllib.parse.urlparse(proxy_url)
        self._proxy_scheme = parsed.scheme or "http"
        self._proxy_host = parsed.netloc or proxy_url

    def proxy_open(self, req: urllib.request.Request, proxy: str, type: str) -> Any:  # noqa: A002
        # 不调用 urllib.request.proxy_bypass()，彻底杜绝宿主机代理排除表导致直连
        req.set_proxy(self._proxy_host, self._proxy_scheme)
        return None


def _build_strict_proxy_opener(proxy_url: str) -> urllib.request.OpenerDirector:
    """构造严格只走指定代理的 opener（绝不继承系统/环境变量代理，绝不受 NO_PROXY/ProxyOverride 绕过）。"""
    return urllib.request.build_opener(_StrictProxyHandler(proxy_url))


_NEUTRAL_HTTP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

NEUTRAL_TRACE_URLS: tuple[str, ...] = (
    "https://1.1.1.1/cdn-cgi/trace",
    "https://www.cloudflare.com/cdn-cgi/trace",
)


def select_safe_trace_urls(
    trace_urls: tuple[str, ...] | list[str],
    *,
    allow_claude: bool = False,
) -> tuple[str, ...]:
    """过滤出安全的 Trace 探测列表；默认剔除 claude.ai/anthropic.com，防止高频看门狗主动污染住宅 IP Bot 分数。"""
    cleaned = [str(u).strip() for u in trace_urls if str(u).strip()]
    if allow_claude:
        return tuple(cleaned) if cleaned else NEUTRAL_TRACE_URLS
    neutral = [
        u
        for u in cleaned
        if "claude.ai" not in u.lower() and "anthropic.com" not in u.lower()
    ]
    return tuple(neutral) if neutral else NEUTRAL_TRACE_URLS


def fetch_cloudflare_trace(
    proxy_url: str,
    trace_urls: tuple[str, ...] | list[str],
    timeout_sec: float = 12.0,
) -> tuple[dict[str, str], str, int]:
    """强制仅经由指定代理请求 Cloudflare Trace，带总时限预算，绝不读取系统代理或直连回退。"""
    opener = _build_strict_proxy_opener(proxy_url)
    errors: list[str] = []
    total_budget = max(3.0, float(timeout_sec))
    deadline = time.monotonic() + total_budget
    url_list = list(trace_urls)
    per_try_cap = max(3.0, total_budget / 2.0) if len(url_list) > 1 else total_budget

    for url in url_list:
        remaining = deadline - time.monotonic()
        if remaining <= 0.2:
            errors.append(f"{url}: 超过总探测时限 ({total_budget:.0f}s)")
            break
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": _NEUTRAL_HTTP_UA,
                "Accept": "text/plain",
            },
        )
        t0 = time.monotonic()
        try:
            with opener.open(req, timeout=min(remaining, per_try_cap)) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            latency_ms = int((time.monotonic() - t0) * 1000)
            parsed = parse_cloudflare_trace(raw)
            if parsed.get("ip"):
                return parsed, url, latency_ms
            errors.append(f"{url}: 响应缺少 ip 字段")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            errors.append(f"{url}: {exc}")

    raise EgressVerificationError(
        f"无法通过代理 {proxy_url} 完成 Cloudflare Trace 检测：" + " | ".join(errors)
    )


def _score_to_grade(score: int | None) -> str | None:
    if score is None:
        return None
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    return "D"


def parse_ip_purity_payload(payload: dict[str, Any], source: str) -> IpPurityInfo:
    """解析公开 IP 情报 JSON（兼容 api.ipapi.is 与 ipwho.is），计算透明风险分。"""
    if "location" in payload or "is_datacenter" in payload:
        # api.ipapi.is 结构
        is_dc = payload.get("is_datacenter")
        is_vpn = payload.get("is_vpn")
        is_proxy = payload.get("is_proxy")
        is_tor = payload.get("is_tor")
        is_abuser = payload.get("is_abuser")
        company = payload.get("company") if isinstance(payload.get("company"), dict) else {}
        asn_obj = payload.get("asn") if isinstance(payload.get("asn"), dict) else {}
        loc_obj = payload.get("location") if isinstance(payload.get("location"), dict) else {}

        comp_type = str(company.get("type") or "").lower()
        asn_type = str(asn_obj.get("type") or "").lower()
        eff_type = comp_type or asn_type
        is_dual = comp_type == "isp" and asn_type == "isp" and is_dc is not True

        is_res: bool | None
        if is_dc is True or eff_type == "hosting":
            is_res = False
        elif eff_type in ("isp", "residential", "mobile") or is_dc is False:
            is_res = True
        else:
            is_res = None

        score = 92
        breakdown: list[dict[str, Any]] = []
        if is_res is True:
            score += 6
            breakdown.append(
                {
                    "item": "双 ISP 住宅属性" if is_dual else "ISP / 住宅网络",
                    "delta": 6,
                    "detail": f"company={comp_type or '-'} / asn={asn_type or '-'}",
                    "source": source,
                }
            )
        if is_dc is True:
            score -= 48
            breakdown.append({"item": "机房 IP (Datacenter)", "delta": -48, "detail": "is_datacenter=true", "source": source})
        if is_vpn is True:
            score -= 28
            breakdown.append({"item": "VPN 出口特征", "delta": -28, "detail": "is_vpn=true", "source": source})
        if is_proxy is True:
            score -= 25
            breakdown.append({"item": "公开代理特征", "delta": -25, "detail": "is_proxy=true", "source": source})
        if is_tor is True:
            score -= 55
            breakdown.append({"item": "Tor 出口节点", "delta": -55, "detail": "is_tor=true", "source": source})
        if is_abuser is True:
            score -= 35
            breakdown.append({"item": "滥用历史黑名单", "delta": -35, "detail": "is_abuser=true", "source": source})
        score = max(0, min(100, score))

        ip_type = (
            "机房 (Datacenter)"
            if is_dc is True
            else ("双 ISP 住宅" if is_dual else ("住宅 / ISP" if is_res is True else "未知"))
        )
        asn_val = f"AS{asn_obj['asn']}" if asn_obj.get("asn") else None
        org_val = str(asn_obj.get("org") or company.get("name") or "").strip() or None
        country = str(loc_obj.get("country_code") or loc_obj.get("country") or "").strip().upper() or None
        city = str(loc_obj.get("city") or "").strip() or None
        geo_tz = str(loc_obj.get("timezone") or "").strip() or None

        return IpPurityInfo(
            trust_score=score,
            ip_type=ip_type,
            is_residential=is_res,
            is_datacenter=is_dc if isinstance(is_dc, bool) else None,
            is_vpn=is_vpn if isinstance(is_vpn, bool) else None,
            is_proxy=is_proxy if isinstance(is_proxy, bool) else None,
            is_tor=is_tor if isinstance(is_tor, bool) else None,
            is_abuser=is_abuser if isinstance(is_abuser, bool) else None,
            asn=asn_val,
            org=org_val,
            country=country,
            city=city,
            geo_timezone=geo_tz,
            source=source,
            grade=_score_to_grade(score),
            is_dual_isp=is_dual,
            sources_checked=1,
            country_consensus=f"1/1 {country}" if country else None,
            breakdown=tuple(breakdown),
        )

    # ipwho.is 兜底结构
    conn = payload.get("connection") if isinstance(payload.get("connection"), dict) else {}
    tz_obj = payload.get("timezone") if isinstance(payload.get("timezone"), dict) else {}
    asn_num = conn.get("asn")
    country = str(payload.get("country_code") or payload.get("country") or "").strip().upper() or None
    return IpPurityInfo(
        trust_score=None,
        ip_type="未知",
        is_residential=None,
        is_datacenter=None,
        is_vpn=None,
        is_proxy=None,
        is_tor=None,
        is_abuser=None,
        asn=f"AS{asn_num}" if asn_num else None,
        org=str(conn.get("isp") or conn.get("org") or "").strip() or None,
        country=country,
        city=str(payload.get("city") or "").strip() or None,
        geo_timezone=str(tz_obj.get("id") or "").strip() or None,
        source=source,
        grade=None,
        is_dual_isp=None,
        sources_checked=1,
        country_consensus=f"1/1 {country}" if country else None,
        breakdown=(),
    )


def aggregate_ip_purity_sources(
    ipapi_data: dict[str, Any] | None = None,
    ipinfo_data: dict[str, Any] | None = None,
    ipapi_com_data: dict[str, Any] | None = None,
    ipwho_data: dict[str, Any] | None = None,
) -> IpPurityInfo | None:
    """多源交叉聚合 IP 纯净度评分（ipapi.is + ipinfo.io + ip-api.com + ipwho.is），返回透明等级与扣分明细。"""
    checked_sources: list[str] = []
    countries: list[str] = []
    breakdown: list[dict[str, Any]] = []

    ipapi_info: IpPurityInfo | None = None
    is_dual = False
    comp_type = ""
    asn_type = ""
    if isinstance(ipapi_data, dict) and ("location" in ipapi_data or "is_datacenter" in ipapi_data):
        checked_sources.append("ipapi.is")
        ipapi_info = parse_ip_purity_payload(ipapi_data, source="ipapi.is")
        comp = ipapi_data.get("company") if isinstance(ipapi_data.get("company"), dict) else {}
        asn_obj = ipapi_data.get("asn") if isinstance(ipapi_data.get("asn"), dict) else {}
        comp_type = str(comp.get("type") or "").lower()
        asn_type = str(asn_obj.get("type") or "").lower()
        is_dual = comp_type == "isp" and asn_type == "isp" and ipapi_info.is_datacenter is not True
        if ipapi_info.country:
            countries.append(ipapi_info.country.upper())

    ipinfo_country: str | None = None
    ipinfo_city: str | None = None
    ipinfo_tz: str | None = None
    ipinfo_asn: str | None = None
    ipinfo_org: str | None = None
    if isinstance(ipinfo_data, dict) and (ipinfo_data.get("country") or ipinfo_data.get("org")):
        checked_sources.append("ipinfo.io")
        c = str(ipinfo_data.get("country") or "").strip().upper() or None
        ipinfo_country = c
        if c:
            countries.append(c)
        ipinfo_city = str(ipinfo_data.get("city") or "").strip() or None
        ipinfo_tz = str(ipinfo_data.get("timezone") or "").strip() or None
        org_raw = str(ipinfo_data.get("org") or "").strip()
        if org_raw.startswith("AS"):
            parts = org_raw.split(" ", 1)
            ipinfo_asn = parts[0]
            ipinfo_org = parts[1].strip() if len(parts) > 1 else org_raw
        elif org_raw:
            ipinfo_org = org_raw

    com_hosting: bool | None = None
    com_proxy: bool | None = None
    com_country: str | None = None
    com_city: str | None = None
    com_tz: str | None = None
    com_asn: str | None = None
    com_org: str | None = None
    if isinstance(ipapi_com_data, dict) and ipapi_com_data.get("status", "success") == "success" and (
        ipapi_com_data.get("countryCode") or ipapi_com_data.get("isp")
    ):
        checked_sources.append("ip-api.com")
        c = str(ipapi_com_data.get("countryCode") or "").strip().upper() or None
        com_country = c
        if c:
            countries.append(c)
        com_city = str(ipapi_com_data.get("city") or "").strip() or None
        com_tz = str(ipapi_com_data.get("timezone") or "").strip() or None
        as_raw = str(ipapi_com_data.get("as") or "").strip()
        if as_raw.startswith("AS"):
            com_asn = as_raw.split(" ", 1)[0]
        com_org = str(ipapi_com_data.get("isp") or ipapi_com_data.get("org") or "").strip() or None
        if isinstance(ipapi_com_data.get("hosting"), bool):
            com_hosting = ipapi_com_data["hosting"]
        if isinstance(ipapi_com_data.get("proxy"), bool):
            com_proxy = ipapi_com_data["proxy"]

    ipwho_info: IpPurityInfo | None = None
    if isinstance(ipwho_data, dict) and ipwho_data.get("success", True) is not False and (
        ipwho_data.get("country_code") or ipwho_data.get("connection")
    ):
        checked_sources.append("ipwho.is")
        ipwho_info = parse_ip_purity_payload(ipwho_data, source="ipwho.is")
        if ipwho_info.country:
            countries.append(ipwho_info.country.upper())

    if not checked_sources:
        return None

    dc_hits = int(bool(ipapi_info and ipapi_info.is_datacenter is True)) + int(com_hosting is True)
    proxy_hits = int(bool(ipapi_info and ipapi_info.is_proxy is True)) + int(com_proxy is True)
    is_vpn = ipapi_info.is_vpn if ipapi_info else None
    is_tor = ipapi_info.is_tor if ipapi_info else None
    is_abuser = ipapi_info.is_abuser if ipapi_info else None
    is_dc = True if dc_hits > 0 else (False if (ipapi_info and ipapi_info.is_datacenter is False) or com_hosting is False else None)
    is_proxy = True if proxy_hits > 0 else (False if (ipapi_info and ipapi_info.is_proxy is False) or com_proxy is False else None)
    is_res: bool | None
    if is_dc is True:
        is_res = False
    elif is_dual or (ipapi_info and ipapi_info.is_residential is True):
        is_res = True
    else:
        is_res = ipapi_info.is_residential if ipapi_info else None

    score = 90
    if ipapi_info is None:
        score -= 24
        breakdown.append(
            {
                "item": "核心风控库未命中",
                "delta": -24,
                "detail": "ipapi.is 未返回，仅免费库参考，建议点「深度检测」",
                "source": "风控降级",
            }
        )
    elif is_dual:
        score += 8
        breakdown.append(
            {
                "item": "双 ISP 原生住宅链路",
                "delta": 8,
                "detail": f"company={comp_type} & asn={asn_type}",
                "source": "ipapi.is",
            }
        )
    elif is_res is True:
        score += 4
        breakdown.append(
            {
                "item": "住宅 / ISP 属性确认",
                "delta": 4,
                "detail": "非机房托管网络",
                "source": "ipapi.is",
            }
        )

    if dc_hits >= 2:
        score -= 48
        breakdown.append(
            {"item": "双源判定机房 (Datacenter)", "delta": -48, "detail": "ipapi.is + ip-api.com", "source": "交叉验证"}
        )
    elif dc_hits == 1:
        who = "ipapi.is" if (ipapi_info and ipapi_info.is_datacenter is True) else "ip-api.com"
        score -= 30
        breakdown.append(
            {"item": "单源疑似机房/Hosting", "delta": -30, "detail": f"{who} 标记托管网段", "source": who}
        )

    if is_vpn is True:
        score -= 26
        breakdown.append({"item": "VPN 出口特征", "delta": -26, "detail": "is_vpn=true", "source": "ipapi.is"})

    if proxy_hits >= 2:
        score -= 22
        breakdown.append({"item": "双源判定代理节点", "delta": -22, "detail": "ipapi.is + ip-api.com", "source": "交叉验证"})
    elif proxy_hits == 1:
        who = "ipapi.is" if (ipapi_info and ipapi_info.is_proxy is True) else "ip-api.com"
        score -= 14
        breakdown.append({"item": "单源标记 Proxy", "delta": -14, "detail": f"{who} 标记 proxy=true", "source": who})

    if is_tor is True:
        score -= 55
        breakdown.append({"item": "Tor 匿名出口", "delta": -55, "detail": "is_tor=true", "source": "ipapi.is"})
    if is_abuser is True:
        score -= 32
        breakdown.append({"item": "滥用历史黑名单", "delta": -32, "detail": "is_abuser=true", "source": "ipapi.is"})

    unique_countries = list(dict.fromkeys(countries))
    country_consensus: str | None = None
    if len(countries) >= 2:
        if len(unique_countries) == 1:
            country_consensus = f"{len(countries)}/{len(countries)} {unique_countries[0]}"
            score += 2
            breakdown.append(
                {
                    "item": "多源国家地理一致",
                    "delta": 2,
                    "detail": country_consensus,
                    "source": ", ".join(checked_sources),
                }
            )
        else:
            country_consensus = "冲突: " + "/".join(unique_countries)
            score -= 12
            breakdown.append(
                {
                    "item": "多源地理定位冲突",
                    "delta": -12,
                    "detail": country_consensus,
                    "source": ", ".join(checked_sources),
                }
            )
    elif len(unique_countries) == 1:
        country_consensus = f"1/1 {unique_countries[0]}"

    final_score: int | None
    if ipapi_info is None and com_hosting is None and com_proxy is None:
        final_score = None
    else:
        capped = min(68, score) if ipapi_info is None else score
        final_score = max(0, min(100, capped))

    ip_type = (
        "机房 (Datacenter)"
        if is_dc is True
        else (
            "待核验"
            if ipapi_info is None
            else ("双 ISP 住宅" if is_dual else ("住宅 / ISP" if is_res is True else "商业/未知"))
        )
    )

    return IpPurityInfo(
        trust_score=final_score,
        ip_type=ip_type,
        is_residential=is_res,
        is_datacenter=is_dc,
        is_vpn=is_vpn,
        is_proxy=is_proxy,
        is_tor=is_tor,
        is_abuser=is_abuser,
        asn=(ipapi_info.asn if ipapi_info else None) or ipinfo_asn or com_asn or (ipwho_info.asn if ipwho_info else None),
        org=(ipapi_info.org if ipapi_info else None) or ipinfo_org or com_org or (ipwho_info.org if ipwho_info else None),
        country=(ipapi_info.country if ipapi_info else None) or ipinfo_country or com_country or (ipwho_info.country if ipwho_info else None),
        city=(ipapi_info.city if ipapi_info else None) or ipinfo_city or com_city or (ipwho_info.city if ipwho_info else None),
        geo_timezone=(ipapi_info.geo_timezone if ipapi_info else None) or ipinfo_tz or com_tz or (ipwho_info.geo_timezone if ipwho_info else None),
        source=" + ".join(checked_sources),
        grade=_score_to_grade(final_score),
        is_dual_isp=is_dual,
        sources_checked=len(checked_sources),
        country_consensus=country_consensus,
        breakdown=tuple(breakdown),
    )


def _fetch_json_via_proxy(proxy_url: str, url: str, timeout_sec: float) -> dict[str, Any] | None:
    opener = _build_strict_proxy_opener(proxy_url)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": _NEUTRAL_HTTP_UA,
            "Accept": "application/json",
        },
    )
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return None


def fetch_multi_source_ip_purity(
    proxy_url: str,
    ip: str,
    url_template: str = "https://api.ipapi.is/?q={ip}",
    timeout_sec: float = 8.0,
) -> IpPurityInfo | None:
    """并发且严格经由账号代理请求多源 IP 情报并交叉聚合评分。"""
    ipapi_url = (url_template or "https://api.ipapi.is/?q={ip}").replace("{ip}", ip)
    ipinfo_url = f"https://ipinfo.io/{ip}/json"
    ipapi_com_url = (
        f"http://ip-api.com/json/{ip}"
        "?fields=status,countryCode,city,timezone,isp,org,as,proxy,hosting"
    )

    results: dict[str, dict[str, Any] | None] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futs = {
            "ipapi": pool.submit(_fetch_json_via_proxy, proxy_url, ipapi_url, timeout_sec),
            "ipinfo": pool.submit(_fetch_json_via_proxy, proxy_url, ipinfo_url, timeout_sec),
            "ipapi_com": pool.submit(_fetch_json_via_proxy, proxy_url, ipapi_com_url, timeout_sec),
        }
        for key, fut in futs.items():
            try:
                results[key] = fut.result(timeout=timeout_sec + 1.0)
            except Exception:
                results[key] = None

    agg = aggregate_ip_purity_sources(
        ipapi_data=results.get("ipapi"),
        ipinfo_data=results.get("ipinfo"),
        ipapi_com_data=results.get("ipapi_com"),
    )
    if agg is not None:
        return agg

    ipwho_data = _fetch_json_via_proxy(proxy_url, f"https://ipwho.is/{ip}", timeout_sec)
    return aggregate_ip_purity_sources(ipwho_data=ipwho_data)


def fetch_ip_purity(
    proxy_url: str,
    ip: str,
    url_template: str = "https://api.ipapi.is/?q={ip}",
    timeout_sec: float = 8.0,
) -> IpPurityInfo | None:
    """严格经由账号代理获取出口 IP 的住宅/机房纯净度与地理时区（失败时优雅降级返回 None）。"""
    opener = _build_strict_proxy_opener(proxy_url)
    candidates: list[str] = []
    if url_template:
        candidates.append(url_template.replace("{ip}", ip))
    fallback = f"https://ipwho.is/{ip}"
    if fallback not in candidates:
        candidates.append(fallback)

    for url in candidates:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": _NEUTRAL_HTTP_UA,
                "Accept": "application/json",
            },
        )
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("success", True) is not False:
                return parse_ip_purity_payload(data, source=url.split("?")[0])
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            continue
    return None


def probe_claude_endpoints(
    proxy_url: str,
    timeout_sec: float = 8.0,
) -> dict[str, dict[str, Any]]:
    """经由账号代理并发探测 Claude 核心域名连通性与响应耗时（仅手动体检时调用）。"""
    targets = {
        "claude.ai": "https://claude.ai/cdn-cgi/trace",
        "api.anthropic.com": "https://api.anthropic.com/",
    }

    def _probe_one(name: str, url: str) -> tuple[str, dict[str, Any]]:
        opener = _build_strict_proxy_opener(proxy_url)
        req = urllib.request.Request(
            url,
            headers={"User-Agent": _NEUTRAL_HTTP_UA},
            method="GET",
        )
        t0 = time.monotonic()
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                code = int(getattr(resp, "status", 200))
            ms = int((time.monotonic() - t0) * 1000)
            return name, {"ok": True, "code": code, "ms": ms}
        except urllib.error.HTTPError as exc:
            ms = int((time.monotonic() - t0) * 1000)
            code = int(exc.code)
            if name == "claude.ai":
                # claude.ai/cdn-cgi/trace 返回 403 明确代表 Cloudflare 拦截/地区封锁，绝不可视作正常可达
                reachable = code in (200, 301, 302)
                entry: dict[str, Any] = {"ok": reachable, "code": code, "ms": ms}
                if code == 403:
                    entry["blocked"] = True
                return name, entry
            # Anthropic API 根路径返回 401/403/404/405 属于正常网络可达（未携带 API Key）
            reachable = code in (200, 301, 302, 400, 401, 403, 404, 405)
            return name, {"ok": reachable, "code": code, "ms": ms}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            ms = int((time.monotonic() - t0) * 1000)
            return name, {"ok": False, "code": None, "ms": ms, "error": str(exc)}

    report: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as pool:
        futs = [pool.submit(_probe_one, name, url) for name, url in targets.items()]
        for fut in futs:
            name, data = fut.result()
            report[name] = data
    return report


def check_timezone_status(
    expected_iana: str,
    geo_timezone: str | None = None,
    cdp_override_enabled: bool = False,
    *,
    host_tz: tuple[str | None, str | None] | None = None,
) -> dict[str, Any]:
    """返回结构化时区一致性状态，用于 UI 分级展示、一键对齐与 Desktop 硬门禁。"""
    geo_mismatch = bool(geo_timezone and geo_timezone.lower() != expected_iana.lower())
    host_chk = is_windows_tz_matching(expected_iana, host_tz=host_tz)
    win_tz = host_chk["current_win_tz"]
    mapped_iana = host_chk["current_iana"]
    host_mismatch = bool(win_tz and not host_chk["ok"])

    if geo_mismatch:
        level = "warn"
        message = f"出口 IP 地理时区为 {geo_timezone}，与账号配置时区 {expected_iana} 不一致（建议一键对齐）"
    elif host_mismatch and not cdp_override_enabled:
        current_label = f"{win_tz} ({mapped_iana})" if mapped_iana else str(win_tz)
        level = "warn"
        message = f"Windows 系统时区为 {current_label}，与目标时区 {expected_iana} 不同（建议开启 CDP 时区覆写或修改本机时区）"
    elif host_mismatch and cdp_override_enabled:
        level = "info"
        message = f"Chrome/Edge 已通过 CDP 自动覆写为 {expected_iana}；启动 Claude Desktop 需先将本机系统时区改为 {expected_iana}"
    else:
        level = "ok"
        message = ""

    return {
        "level": level,
        "geo_mismatch": geo_mismatch,
        "geo_timezone": geo_timezone,
        "host_mismatch": host_mismatch,
        "host_tz": host_chk,
        "message": message,
    }


def check_windows_timezone_notice(
    expected_iana: str,
    geo_timezone: str | None = None,
    cdp_override_enabled: bool = False,
    *,
    host_tz: tuple[str | None, str | None] | None = None,
) -> str | None:
    """比对 Windows 系统时区、账号绑定时区与出口 IP 地理时区，返回明确提示。"""
    notices: list[str] = []
    if geo_timezone and geo_timezone.lower() != expected_iana.lower():
        notices.append(
            f"出口 IP 地理时区为 {geo_timezone}，与账号配置时区 {expected_iana} 不一致"
        )

    win_tz, mapped_iana = host_tz if host_tz is not None else get_windows_timezone_iana()
    if win_tz and (not mapped_iana or mapped_iana.lower() != expected_iana.lower()):
        current_label = f"{win_tz} ({mapped_iana})" if mapped_iana else win_tz
        if cdp_override_enabled:
            notices.append(
                f"Windows 系统时区为 {current_label}，与目标时区 {expected_iana} 不同"
                "（Chrome/Edge 已启用 CDP 引擎级时区覆写，无需改动系统时区；仅 Claude Desktop 读取系统时区）"
            )
        else:
            notices.append(
                f"Windows 系统时区为 {current_label}，与目标时区 {expected_iana} 不同"
                "（Docker/WSL2/Node 原生遵守 TZ，原生 Chrome/Desktop 读系统时区）"
            )

    return "；".join(notices) if notices else None


def verify_account_egress(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    state_store: StateStore | None = None,
    force_skip_lock: bool = False,
    include_purity: bool = False,
    include_services: bool = False,
    allow_claude_trace: bool = False,
) -> VerifyResult:
    """执行启动前出口 IP 自检并按 strict_ip_lock / block_datacenter_ip 决定是否放行。"""
    proxy_url = f"http://127.0.0.1:{account.mihomo_port}"

    if not is_tcp_port_open("127.0.0.1", account.mihomo_port, timeout=0.5):
        result = VerifyResult(
            ok=False,
            account_id=account.account_id,
            actual_ip=None,
            expected_ips=account.expected_exit_ips,
            loc=None,
            colo=None,
            warp=None,
            latency_ms=None,
            trace_url=None,
            reason=f"Mihomo 代理端口 127.0.0.1:{account.mihomo_port} 未监听。",
            tz_warning=check_windows_timezone_notice(account.timezone),
        )
        if state_store:
            state_store.set_last_check(account.account_id, result.to_state_dict())
        return result

    safe_trace_urls = select_safe_trace_urls(
        global_cfg.trace_urls,
        allow_claude=allow_claude_trace,
    )
    try:
        trace, used_url, latency_ms = fetch_cloudflare_trace(
            proxy_url=proxy_url,
            trace_urls=safe_trace_urls,
            timeout_sec=global_cfg.trace_timeout_sec,
        )
    except EgressVerificationError as exc:
        result = VerifyResult(
            ok=False,
            account_id=account.account_id,
            actual_ip=None,
            expected_ips=account.expected_exit_ips,
            loc=None,
            colo=None,
            warp=None,
            latency_ms=None,
            trace_url=None,
            reason=str(exc),
            tz_warning=check_windows_timezone_notice(account.timezone),
        )
        if state_store:
            state_store.set_last_check(account.account_id, result.to_state_dict())
        return result

    actual_ip = trace.get("ip", "").strip()
    loc = trace.get("loc", "").strip().upper() or None
    colo = trace.get("colo", "").strip().upper() or None
    warp = trace.get("warp", "").strip() or None

    need_purity = bool((include_purity or account.block_datacenter_ip) and global_cfg.enable_ip_purity_check)
    sub_timeout = min(8.0, global_cfg.trace_timeout_sec)

    def _run_purity() -> IpPurityInfo | None:
        if global_cfg.multi_source_purity:
            return fetch_multi_source_ip_purity(
                proxy_url=proxy_url,
                ip=actual_ip,
                url_template=global_cfg.ip_purity_url,
                timeout_sec=sub_timeout,
            )
        return fetch_ip_purity(
            proxy_url=proxy_url,
            ip=actual_ip,
            url_template=global_cfg.ip_purity_url,
            timeout_sec=sub_timeout,
        )

    purity: IpPurityInfo | None = None
    services: dict[str, dict[str, Any]] | None = None
    if need_purity and include_services:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fut_purity = pool.submit(_run_purity)
            fut_services = pool.submit(probe_claude_endpoints, proxy_url, sub_timeout)
            purity = fut_purity.result()
            services = fut_services.result()
    else:
        if need_purity:
            purity = _run_purity()
        if include_services:
            services = probe_claude_endpoints(
                proxy_url=proxy_url,
                timeout_sec=sub_timeout,
            )

    tz_warning = check_windows_timezone_notice(
        account.timezone,
        geo_timezone=purity.geo_timezone if purity else None,
        cdp_override_enabled=account.cdp_timezone_override,
    )

    ok = True
    reasons: list[str] = []

    if account.strict_ip_lock and not force_skip_lock:
        if actual_ip not in account.expected_exit_ips:
            ok = False
            reasons.append(
                f"出口 IP 漂移！锁死期望 [{account.expected_exit_ip_display}]，实际 [{actual_ip}]"
            )
        if account.expected_country and loc and loc != account.expected_country:
            ok = False
            reasons.append(
                f"出口国家不匹配！期望 [{account.expected_country}]，实际 [{loc}]"
            )
    elif force_skip_lock and actual_ip not in account.expected_exit_ips:
        reasons.append(
            f"已手动跳过 IP 锁（期望 {account.expected_exit_ip_display}，实际 {actual_ip}）"
        )

    if (
        account.block_datacenter_ip
        and not force_skip_lock
        and purity is not None
        and purity.is_datacenter is True
    ):
        ok = False
        reasons.append(
            f"出口 IP ({actual_ip}) 被识别为机房 IP ({purity.org or 'Datacenter'})，已按防封策略拒绝启动"
        )

    if not force_skip_lock and loc:
        region_info = check_claude_region_support(loc)
        if region_info.get("supported") is False:
            ok = False
            reasons.append(
                f"出口地区 [{loc}] 属于 Anthropic / Claude 官方不支持地区（高危封号禁区），已拒绝启动"
            )

    reason = "；".join(reasons) if reasons else "OK（出口 IP 与锁死配置一致）"
    result = VerifyResult(
        ok=ok,
        account_id=account.account_id,
        actual_ip=actual_ip,
        expected_ips=account.expected_exit_ips,
        loc=loc,
        colo=colo,
        warp=warp,
        latency_ms=latency_ms,
        trace_url=used_url,
        reason=reason,
        tz_warning=tz_warning,
        purity=purity,
        services=services,
    )
    if state_store:
        payload = result.to_state_dict()
        ip_drifted = bool(
            account.strict_ip_lock
            and not force_skip_lock
            and actual_ip
            and actual_ip not in account.expected_exit_ips
        )

        def _commit_check(st: dict[str, Any]) -> None:
            prev = st.get("last_check")
            if isinstance(prev, dict) and prev.get("actual_ip") == actual_ip:
                # 轻量 30s IP 巡检或启动前快检未重测纯净度/Claude 连通性时，保留同 IP 已有体检结果不被清空
                if not include_purity and payload.get("purity") is None and prev.get("purity"):
                    payload["purity"] = prev["purity"]
                if not include_services and not payload.get("services") and prev.get("services"):
                    payload["services"] = prev["services"]
            st["last_check"] = payload
            stats = state_store._normalize_guard_stats(st)
            stats["today"]["egress_checks"] = int(stats["today"].get("egress_checks", 0)) + 1
            stats["total"]["egress_checks"] = int(stats["total"].get("egress_checks", 0)) + 1
            if ip_drifted:
                stats["today"]["ip_drifts"] = int(stats["today"].get("ip_drifts", 0)) + 1
                stats["total"]["ip_drifts"] = int(stats["total"].get("ip_drifts", 0)) + 1
            st["guard_stats"] = stats

        state_store.update(account.account_id, _commit_check)
    return result
