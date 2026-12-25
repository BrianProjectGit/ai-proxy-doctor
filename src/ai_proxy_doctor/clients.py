"""Client-app + platform dimension: settings outside the config file.

A config file is only half of a working setup. The other half lives in
the client app and the OS: iOS Network Extension tunnel toggles
(enforceRoutes, include-all-networks, exclude-APNs), Android per-app
Tunnel and always-on settings, Windows TUN service mode, macOS system
proxy vs TUN, router transparent-proxy plumbing, and each client's own
DNS / IPv6 / MitM switches. The same config can be leak-proof in one
client and broken in another.

This module is the knowledge base plus three consumers:

* ``audit_client`` -- platform/client-aware findings (``client/*``
  codes) for config features that are unsupported, ignored, or
  dangerous on the declared client/platform.
* ``render_guide`` -- a beginner setup checklist (settings to set,
  settings to avoid, verification steps, symptom -> cause table) that
  accompanies a config, in English or Simplified Chinese.
* ``client_guidance`` -- structured guidance for agent JSON output.

Evidence discipline: settings marked ``official`` come from core/client
documentation; ``community`` from widely reported field experience;
``inferred`` from platform mechanics. Uncertain claims are downgraded
to info findings, never errors. See docs/CLIENT-SETTINGS.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .checks import Finding, Severity, is_server_config
from .determinism import is_ascii_digits

PLATFORMS_ALL = ("ios", "android", "windows", "macos", "linux", "router")
# Legacy generator alias: desktop == windows/macos/linux generic.
PLATFORM_ALIASES = {"desktop": "windows", "win": "windows",
                    "osx": "macos", "darwin": "macos",
                    "openwrt": "router", "iphone": "ios", "ipad": "ios"}


def normalize_platform(platform: str | None) -> str | None:
    if not platform:
        return None
    p = platform.strip().lower()
    p = PLATFORM_ALIASES.get(p, p)
    return p if p in PLATFORMS_ALL else None


@dataclass(frozen=True)
class Setting:
    """One app/OS toggle the user must get right outside the config."""
    key: str
    name_en: str
    name_zh: str
    expect_en: str          # what to set it to
    expect_zh: str
    why_en: str
    why_zh: str
    danger: str = ""        # "" | "breaks" | "leaks" | "exposes"
    evidence: str = "official"   # official | community | inferred
    platforms: tuple[str, ...] = ()  # () = all of the client's platforms


@dataclass(frozen=True)
class Client:
    name: str               # CLI id, e.g. "sing-box-mt"
    display: str
    platforms: tuple[str, ...]
    cores: tuple[str, ...]  # config formats it consumes
    settings: tuple[Setting, ...] = ()
    docs: str = ""
    # Versioned knowledge base: guidance verified up to this client
    # version (inclusive); newer versions may have moved/renamed
    # settings -> staleness warning. Empty = unversioned (closed
    # source, no reliable version feed).
    verified_up_to: str = ""
    changelog_url: str = ""
    last_verified: str = "2026-12-15" 


# Platform scope per setting key: a setting that only exists on some
# platforms must never appear in another platform's guide (audit
# 2026-12-15: 30/99 guides leaked cross-platform settings).
_SETTING_PLATFORMS: dict[str, tuple[str, ...]] = {
    # Apple NetworkExtension toggles
    "enforce-routes": ("ios", "macos"),
    "include-all-networks": ("ios", "macos"),
    "exclude-apns": ("ios", "macos"),
    "exclude-local": ("ios", "macos"),
    "on-demand": ("ios", "macos"),
    "stash-on-demand": ("ios", "macos"),
    "wg-ondemand": ("ios", "macos"),
    # Android-only
    "android-per-app": ("android",),
    "android-per-app-generic": ("android",),
    "flclash-per-app": ("android",),
    "neko-per-app": ("android",),
    "neko-always-on": ("android",),
    "android-always-on": ("android",),
    "android-private-dns": ("android",),
    "android-battery": ("android",),
    # Desktop-only
    "desktop-tun": ("windows", "macos", "linux"),
    "desktop-override": ("windows", "macos", "linux"),
    "flclash-tun": ("windows", "macos", "linux"),
    "husi-daemon": ("windows", "macos", "linux"),
    "bettbox-background": ("windows", "macos", "linux"),
    "throne-macos-signing": ("macos",),
    "win-admin": ("windows",),
    "win-firewall": ("windows",),
    "macos-system-proxy": ("macos",),
    "linux-caps": ("linux",),
    "linux-resolved": ("linux",),
    # Router-only
    "router-access-control": ("router",),
    "router-dns-control": ("router",),
    "router-transparent-mode": ("router",),
    "router-dnsmasq": ("router",),
    "router-ipv6": ("router",),
    "router-tproxy": ("router",),
}


def _s(key, en, zh, exp_en, exp_zh, why_en, why_zh,
       danger="", evidence="official"):
    return Setting(key, en, zh, exp_en, exp_zh, why_en, why_zh,
                   danger, evidence,
                   _SETTING_PLATFORMS.get(key, ()))


_IOS_NE_SETTINGS = (
    _s("enforce-routes", "Enforce Routes (enforceRoutes)",
       "强制路由（enforceRoutes）",
       "OFF unless the config was built for it",
       "关，除非配置就是为它设计的",
       "With a TUN config that has no route_address, turning this on "
       "can leave the tunnel with no usable path: all networking dies. "
       "Field-verified on sing-box MT with a tuned split/FakeIP config.",
       "配置的 TUN 没有 route_address 时打开它，隧道可能没有可用路径，"
       "全部断网。已在 sing-box MT 的分流/FakeIP 配置上实测。",
       "breaks", "community"),
    _s("include-all-networks", "Include All Networks",
       "包含所有网络（Include All Networks）",
       "OFF for split-routing configs",
       "分流配置下关",
       "Forces even local/LAN traffic into the tunnel, fighting the "
       "config's direct rules for LAN and Apple services.",
       "会把局域网流量也强制进隧道，和配置里局域网/Apple 直连规则打架。",
       "breaks"),
    _s("exclude-apns", "Exclude APNs Route", "排除 APNs 路由",
       "ON", "开",
       "Apple push must stay direct; proxying APNs delays or breaks "
       "push, passkey and Duo prompts.",
       "Apple 推送必须直连；走代理会延迟或弄坏推送、passkey 和 Duo 弹窗。",
       "breaks", "community"),
    _s("exclude-local", "Exclude Local Networks",
       "排除本地网络", "ON", "开",
       "Keeps LAN devices (printer, NAS, router admin) reachable "
       "outside the tunnel.",
       "让局域网设备（打印机、NAS、路由器后台）在隧道外可达。",
       "breaks"),
    _s("on-demand", "Connect On Demand", "按需连接",
       "ON if you want always-on protection; test after enabling",
       "想要常开保护就开；开完实测",
       "Without it, iOS may leave the tunnel down after reboot or "
       "network change and traffic goes direct unnoticed.",
       "不开的话，重启或换网络后隧道可能没起来，流量悄悄直连。",
       "leaks", "community"),
)

# Clients with their own proprietary config format: the cores tuple
# is only the closest guidance analogue. They do NOT consume
# mihomo/Xray config files, so core-mismatch and core-specific
# implicit-default judgements must not fire for them (audit
# 2026-12-15).
NON_NATIVE_FORMAT_CLIENTS = frozenset({
    "shadowrocket", "quantumult-x", "surge", "loon", "egern",
    "surfboard", "potatso", "daed",
})

CLIENTS: dict[str, Client] = {}


def _reg(client: Client) -> None:
    CLIENTS[client.name] = client


_reg(Client(
    "sing-box-mt", "sing-box MT", ("ios",), ("sing-box",),
    _IOS_NE_SETTINGS + (
        _s("mt-tunnel-settings", "Tunnel settings page",
           "Tunnel 设置页",
           "Review every toggle there after importing a profile",
           "导入配置后逐项检查这一页的开关",
           "MT exposes NE options the JSON cannot express; defaults "
           "differ per version and silently override config intent.",
           "MT 暴露了 JSON 表达不了的 NE 选项；不同版本默认值不同，"
           "会悄悄覆盖配置意图。", "breaks", "community"),
    ),
    "https://sing-box.sagernet.org/", "1.14.12",
    "https://apps.apple.com/us/app/sing-box-mt/id6785326793"))
_reg(Client(
    "sing-box", "sing-box (official app)",
    ("ios", "android", "macos", "windows", "linux"), ("sing-box",),
    _IOS_NE_SETTINGS[:4] + (
        _s("android-per-app", "Android per-app proxy",
           "Android 分应用代理",
           "Leave unset (all apps) unless you deliberately exclude",
           "不设置（全部应用），除非你有意排除",
           "Excluded apps bypass the tunnel entirely: their DNS and "
           "traffic leak outside every config rule.",
           "被排除的应用完全绕过隧道：它的 DNS 和流量不受任何配置规则管。",
           "leaks"),
    ),
    "https://sing-box.sagernet.org/clients/", "1.14.9",
    "https://github.com/SagerNet/sing-box/releases"))
_reg(Client(
    "streisand", "Streisand", ("ios", "macos"), ("xray",),
    _IOS_NE_SETTINGS[:3] + (
        _s("streisand-dns", "App DNS (DoH/DoT/DoU)", "应用 DNS（DoH/DoT/DoU）",
           "DoH or DoT; never DoU (plain UDP)", "DoH 或 DoT；不要 DoU（明文 UDP）",
           "App DNS overlays subscription rules; DoU leaks every lookup.",
           "应用 DNS 与订阅规则叠加；DoU 泄漏每次查询。", "leaks", "community"),
    ),
    "https://streisand.app/"))
# Tier1 verified_up_to pass 2026-12-15: each version below was
# checked against the official release/tag or official docs/App
# Store listing, and every recorded setting name was confirmed to
# still exist under that name (locale/resource files at the tag
# for open-source clients; official manual/App Store text for
# closed-source ones). Renames found: Hiddify "Allow LAN" ->
# "Connection sharing", FlClash per-app -> "App access control",
# NekoBox per-app -> "Apps VPN mode", v2rayN -> "Allow
# connections from the LAN". Shadowrocket stays unversioned: no
# official manual exists (sites claiming to be one are SEO
# impostors) and the App Store text (2.2.93) does not name the
# recorded toggles, so verified_up_to would be a guess.
# Surge has dual version lines (iOS 6.0.1 / Mac 6.12.0 stable,
# 6.13.0 beta); verified_up_to tracks the Mac line because the
# recorded Enhanced Mode toggle is the macOS one.
_reg(Client(
    "shadowrocket", "Shadowrocket", ("ios", "macos"), ("mihomo", "xray"),
    (
        _s("sr-config-mode", "Config mode (proxy / config / direct)",
           "配置模式（代理/配置/直连）",
           "Config mode for split routing",
           "分流用「配置」模式",
           "Proxy mode sends everything through the node and ignores "
           "your split rules; direct mode disables the proxy.",
           "「代理」模式全部走节点、无视分流规则；「直连」等于关代理。",
           "leaks", "community"),
        _s("sr-ipv6", "IPv6 toggle", "IPv6 开关",
           "Match the config: on only if the node/config handles v6",
           "和配置一致：节点/配置能处理 v6 才开",
           "IPv6 on with a v4-only setup leaks or blackholes v6 "
           "traffic outside the rules.",
           "只有 v4 的配置开 IPv6，v6 流量会泄漏或黑洞。",
           "leaks", "community"),
    ),
    "https://apps.apple.com/app/shadowrocket/id932747118", "",
    "https://apps.apple.com/app/shadowrocket/id932747118"))
_reg(Client(
    "quantumult-x", "Quantumult X", ("ios",), ("mihomo",),
    (
        _s("qx-dns", "DNS settings in the profile",
           "配置里的 DNS 设置",
           "Keep the profile DNS; do not add plain system DNS",
           "保留配置的 DNS；不要加明文系统 DNS",
           "QX resolves through its own DNS section; a plain resolver "
           "there leaks every lookup.",
           "QX 用自己的 DNS 段解析；那里放明文解析器，每次查询都泄漏。",
           "leaks", "community"),
        _s("qx-enhanced-compat", "Enhanced Compatibility (Misc settings)", "增强兼容（Misc 设置）",
           "Know its state; it changes TUN capture outside the profile",
           "搞清它的状态；它在配置外改变 TUN 接管方式",
           "Most important QX out-of-profile variable.",
           "QX 最重要的配置外变量。", "breaks", "community"),
        _s("qx-mitm", "MitM / rewrite", "MitM / 重写",
           "OFF unless you installed its CA on purpose",
           "关，除非你有意装了它的 CA 证书",
           "MitM decrypts TLS for rewrites; left on with scripts you "
           "did not audit it is a privacy hole.",
           "MitM 会解密 TLS 做重写；开着又跑没审过的脚本是隐私窟窿。",
           "exposes", "community"),
    ),
    "https://apps.apple.com/app/quantumult-x/id1443988620", "1.9.1",
    "https://apps.apple.com/app/quantumult-x/id1443988620"))
_reg(Client(
    "surge", "Surge", ("ios", "macos"), ("mihomo",),
    (
        _s("surge-enhanced", "Enhanced Mode (macOS)",
           "增强模式（macOS）",
           "ON for full capture; system-proxy mode misses UDP/apps "
           "that ignore proxy settings",
           "要全接管就开；系统代理模式漏 UDP 和不理代理设置的应用",
           "System proxy only catches apps that honour it; TUN/"
           "enhanced mode catches everything.",
           "系统代理只管听话的应用；增强模式/TUN 才全接管。",
           "leaks"),
        _s("surge-dns", "DNS server settings", "DNS 服务器设置",
           "Use encrypted/remote DNS from the profile",
           "用配置里的加密/远程 DNS",
           "A plain local resolver in Surge settings leaks lookups "
           "even when rules proxy the traffic.",
           "Surge 设置里放明文本地解析器，就算流量走代理，查询也泄漏。",
           "leaks"),
    ),
    "https://nssurge.com/", "6.12.0",
    "https://nssurge.com/support/mac/release-notes"))
_reg(Client(
    "loon", "Loon", ("ios", "macos"), ("mihomo",),
    (
        _s("loon-dns", "DNS servers (dns-server / doh-server)",
           "DNS 服务器（dns-server / doh-server）",
           "Keep profile DNS; avoid plain local resolvers",
           "保留配置 DNS；避免明文本地解析器",
           "Same leak class as other iOS clients: resolver choice "
           "outside the rules decides DNS privacy.",
           "和其他 iOS 客户端同类泄漏：规则外的解析器选择决定 DNS 隐私。",
           "leaks", "community"),
    ),
    "https://apps.apple.com/app/loon/id1373567447", "3.5.4",
    "https://apps.apple.com/app/loon/id1373567447"))
_reg(Client(
    "hiddify", "Hiddify",
    ("ios", "android", "windows", "macos", "linux"), ("sing-box",),
    (
        _s("hiddify-mode", "Service mode (TUN vs system proxy)",
           "服务模式（TUN 还是系统代理）",
           "TUN mode for leak protection",
           "要防泄漏用 TUN 模式",
           "System-proxy mode misses apps that ignore proxy settings "
           "and most UDP.",
           "系统代理模式漏不理代理设置的应用和大部分 UDP。",
           "leaks"),
        _s("hiddify-full-config", "Enable full config", "启用完整配置",
           "ON if you imported a full sing-box config; OFF means only outbounds are taken and DNS/routing are rebuilt by app settings",
           "导入完整 sing-box 配置就开；不开只取 outbounds，DNS/路由由应用设置重建",
           "The imported file is not what runs unless full-config is on.",
           "不开完整配置，跑的就不是你导入的文件。", "breaks"),
        _s("hiddify-allow-lan", "Connection sharing (allow LAN)",
           "连接共享（允许局域网）",
           "OFF unless other devices deliberately use it",
           "关，除非有意给其他设备用",
           "Opens your proxy to the whole LAN; on untrusted Wi-Fi "
           "strangers can route through your node.",
           "把代理开放给整个局域网；在不可信 Wi-Fi 上陌生人能借你的节点上网。",
           "exposes", "community"),
    ),
    "https://hiddify.com/", "5.9.15", "https://github.com/hiddify/hiddify-app/releases"))
_reg(Client(
    "clash-verge", "Clash Verge Rev",
    ("windows", "macos", "linux"), ("mihomo",),
    (
        _s("verge-tun", "TUN mode", "TUN 模式",
           "ON for full capture (needs service mode/admin)",
           "要全接管就开（需要服务模式/管理员）",
           "Without TUN, only system-proxy-aware apps are proxied; "
           "games, UDP and CLI tools go direct.",
           "不开 TUN，只有认系统代理的应用走代理；游戏、UDP、命令行工具直连。",
           "leaks"),
        _s("verge-service", "Service mode", "服务模式",
           "Install/enable it before TUN; re-check after updates",
           "开 TUN 前先装/启用；更新后复查",
           "TUN without the privileged service silently fails or "
           "half-applies on Windows/macOS.",
           "没有特权服务的 TUN 在 Windows/macOS 上会静默失败或半生效。",
           "breaks", "community"),
        _s("verge-system-proxy", "System proxy toggle",
           "系统代理开关",
           "Do not run system proxy AND TUN with conflicting ports",
           "不要系统代理和 TUN 端口冲突着一起开",
           "Double capture loops or bypasses depending on order; "
           "pick one capture method.",
           "双重接管会回环或绕过，看顺序；接管方式只选一种。",
           "breaks", "community"),
    ),
    "https://github.com/clash-verge-rev/clash-verge-rev", "2.5.10", "https://github.com/clash-verge-rev/clash-verge-rev/releases"))
_reg(Client(
    "flclash", "FlClash",
    ("android", "windows", "macos", "linux"), ("mihomo",),
    (
        _s("flclash-tun", "TUN mode", "TUN 模式",
           "ON for full capture", "要全接管就开",
           "Same capture gap as other GUI clients in system-proxy "
           "mode.", "系统代理模式下和其他 GUI 客户端一样的接管缺口。",
           "leaks", "community"),
        _s("flclash-per-app", "App access control (Android per-app)",
           "应用访问控制（Android 分应用）",
           "All apps unless deliberately excluded",
           "全部应用，除非有意排除",
           "Excluded apps bypass every rule.", "被排除的应用绕过全部规则。",
           "leaks", "community"),
    ),
    "https://github.com/concord-net/FlClash", "0.9.5", "https://github.com/concord-net/FlClash/releases"))
_reg(Client(
    "v2rayn", "v2rayN", ("windows", "linux", "macos"), ("xray", "sing-box"),
    (
        _s("v2rayn-tun", "Enable Tun (TUN mode)", "Enable Tun（TUN 模式）",
           "ON for full capture (admin rights required)",
           "要全接管就开（需要管理员权限）",
           "Default system-proxy mode misses UDP and apps ignoring "
           "proxy settings.", "默认系统代理模式漏 UDP 和不理代理设置的应用。",
           "leaks"),
        _s("v2rayn-routing", "Routing mode (global / bypass-CN / custom)",
           "路由模式（全局/绕过大陆/自定义）",
           "Match the config's intent; custom rules override config",
           "和配置意图一致；自定义规则会覆盖配置",
           "GUI routing presets rewrite the core config; a mismatch "
           "silently changes split behaviour.",
           "GUI 路由预设会重写核心配置；不一致就悄悄改掉分流行为。",
           "leaks", "community"),
        _s("v2rayn-allow-lan", "Allow connections from the LAN",
           "允许局域网连接", "OFF unless deliberate", "关，除非有意",
           "Exposes the local proxy port to the LAN.",
           "把本地代理端口暴露给局域网。", "exposes"),
    ),
    "https://github.com/2dust/v2rayN", "7.25.6", "https://github.com/2dust/v2rayN/releases"))
_reg(Client(
    "nekobox", "NekoBox", ("android",), ("sing-box", "xray"),
    (
        _s("neko-per-app", "Apps VPN mode (per-app proxy, bypass/only)",
           "应用 VPN 模式（分应用代理，绕过/仅代理）",
           "All apps unless deliberately excluded",
           "全部应用，除非有意排除",
           "Bypass-mode apps leak outside all rules.",
           "绕过模式的应用在全部规则外泄漏。", "leaks"),
        _s("neko-always-on", "Android always-on VPN + block without VPN",
           "Android 常开 VPN + 无 VPN 时阻断",
           "ON both for fail-closed behaviour",
           "两个都开，做到断开即阻断",
           "Without block-without-VPN, a tunnel drop silently falls "
           "back to direct.", "不开阻断，隧道一掉就悄悄直连。",
           "leaks"),
    ),
    "https://github.com/MatsuriDayo/NekoBoxForAndroid", "1.4.2", "https://github.com/MatsuriDayo/NekoBoxForAndroid/releases"))
_reg(Client(
    "openwrt", "OpenWrt router (transparent proxy)",
    ("router",), ("sing-box", "mihomo", "xray"),
    (
        _s("router-dnsmasq", "dnsmasq upstream / DNS redirect",
           "dnsmasq 上游 / DNS 重定向",
           "Force LAN DNS (port 53) into the core; block DoT/DoH "
           "bypass if you need strict control",
           "把局域网 DNS（53 端口）强制进核心；要严格就拦 DoT/DoH 绕过",
           "Devices with hardcoded DNS (TVs, IoT) bypass the core "
           "unless the router redirects port 53.",
           "写死 DNS 的设备（电视、IoT）不重定向 53 端口就绕过核心。",
           "leaks", "community"),
        _s("router-ipv6", "Router IPv6 (RA/DHCPv6/NAT66)",
           "路由器 IPv6（RA/DHCPv6/NAT66）",
           "Decide deliberately: proxy v6, NAT66, or no global v6; "
           "never advertise a prefix the proxy does not handle",
           "有意决定：代理 v6、NAT66、或不发全球 v6；不要发代理管不了的前缀",
           "A global IPv6 prefix with v4-only proxying leaks every "
           "device's real v6 address and traffic.",
           "发了全球 IPv6 前缀却只代理 v4，每台设备的真实 v6 都泄漏。",
           "leaks", "community"),
        _s("router-tproxy", "TPROXY/redirect mode + firewall order",
           "TPROXY/重定向模式 + 防火墙顺序",
           "Verify with a LAN device after every firewall change",
           "每次改防火墙后用局域网设备实测",
           "Rule-order mistakes silently send LAN traffic direct "
           "while the router itself looks proxied.",
           "规则顺序错了，局域网流量悄悄直连，路由器自己却看着正常。",
           "leaks", "community"),
    ),
    "https://openwrt.org/", "", "https://openwrt.org/releases/start"))

# --- v0.15.0 expansion: 99 verified client x platform combos total ---
# Every entry below was verified 2026-12-15 against official docs,
# official GitHub README/releases, or App Store / Google Play listings.
# Skipped for lack of official verification: FoXray (listing gone),
# AnXray (repo 404), V2Box settings, Kitsunebi, HomeProxy settings
# (no official manual), NekoRay/Qv2ray/Matsuri/SagerNet app (dead),
# ClashX Pro / Clash for Android (dead, no official channel).
# Settings marked community/inferred are downgraded accordingly;
# platform-generic settings are labelled inferred where the client
# manual does not name the toggle.

_DESKTOP_CAPTURE = (
    _s("desktop-tun", "TUN mode vs system proxy", "TUN 模式还是系统代理",
       "TUN for full capture; system proxy only catches proxy-aware apps",
       "要全接管开 TUN；系统代理只管认代理设置的应用",
       "System-proxy mode misses UDP, games and CLI tools.",
       "系统代理模式漏 UDP、游戏和命令行工具。", "leaks"),
    _s("desktop-override", "Override / merge / script layer",
       "覆写 / 合并 / 脚本层",
       "Know what it rewrites; it can override subscription DNS/rules",
       "搞清它改了什么；它能覆盖订阅的 DNS/规则",
       "The running config is subscription + override, not the file "
       "you imported.", "实际运行的是订阅+覆写，不是你导入的文件。",
       "leaks", "community"),
)
_ANDROID_CAPTURE = (
    _s("android-per-app-generic", "Per-app proxy selection",
       "分应用代理选择",
       "All apps unless deliberately excluded",
       "全部应用，除非有意排除",
       "Excluded apps bypass the tunnel and every rule.",
       "被排除的应用绕过隧道 和全部规则。", "leaks", "inferred"),
)
_ROUTER_CAPTURE = (
    _s("router-transparent-mode", "Transparent proxy mode",
       "透明代理模式",
       "TPROXY/TUN (not Redirect-only) when UDP/IPv6 must be captured",
       "要接管 UDP/IPv6 就用 TPROXY/TUN，不要只用 Redirect",
       "Redirect-only capture leaks UDP and IPv6 from LAN devices.",
       "只用 Redirect 会漏局域网设备的 UDP 和 IPv6。", "leaks"),
    _s("router-dns-control", "DNS control / hijack",
       "DNS 控制 / 劫持",
       "Force LAN DNS into the core; browser Secure DNS off on clients",
       "把局域网 DNS 强制进核心；客户端浏览器安全 DNS 关掉",
       "Hardcoded-DNS devices and browser DoH bypass router DNS policy.",
       "写死 DNS 的设备和浏览器 DoH 会绕过路由器 DNS 策略。", "leaks"),
    _s("router-access-control", "Access control / device whitelist",
       "访问控制 / 设备白名单",
       "No excluded LAN host unless deliberate",
       "没有有意排除的局域网设备",
       "Whitelisted devices go direct silently.",
       "白名单设备悄悄直连。", "leaks", "community"),
)
_IOS_CAPTURE = _IOS_NE_SETTINGS[:4]


def _reg2(name, display, platforms, cores, settings, docs,
          verified="", changelog=""):
    _reg(Client(name, display, platforms, cores, settings, docs,
                verified, changelog))


_reg2("stash", "Stash", ("ios", "macos"), ("mihomo",),
      _IOS_CAPTURE + (
          _s("stash-on-demand", "On Demand (SSID exclusion)",
             "按需连接（SSID 排除）",
             "No excluded SSID unless intentional",
             "没有有意排除的 SSID",
             "Excluded-SSID traffic bypasses the proxy entirely.",
             "被排除 SSID 的流量完全绕过代理。", "leaks"),
          _s("stash-lan", "Allow LAN Devices / Enable LAN Access",
             "允许局域网设备 / 启用局域网访问",
             "OFF unless sharing the proxy to LAN",
             "关，除非有意把代理共享给局域网",
             "Exposes the HTTP/SOCKS proxy (7890) to the LAN.",
             "把 HTTP/SOCKS 代理（7890）暴露给局域网。", "exposes"),
          _s("stash-mitm", "MitM + CA trust", "MitM + CA 信任",
             "OFF / empty host list unless debugging",
             "关 / 主机列表为空，除非调试",
             "Decrypts HTTPS for listed hosts; never share the CA.",
             "解密列表内主机的 HTTPS；绝不分享 CA。", "exposes"),
      ), "https://stash.wiki/en", "5.1.0",
      "https://stash.wiki/en/release-notes/ios")
_reg2("egern", "Egern", ("ios", "macos"), ("xray", "hysteria2", "tuic"),
      _IOS_CAPTURE + (
          _s("egern-mitm", "Global MITM + root certificate",
             "全局 MITM + 根证书",
             "OFF unless debugging", "关，除非调试",
             "Decrypts HTTPS traffic.", "解密 HTTPS 流量。", "exposes"),
          _s("egern-modules", "Modules", "模块",
             "Only trusted modules enabled",
             "只启用可信模块",
             "Modules can inject bypass lists and real-IP domains "
             "that send traffic direct.",
             "模块能注入绕过名单和真实 IP 域名，让流量直连。",
             "leaks"),
          _s("egern-external", "allow_external_connections",
             "allow_external_connections（允许外部连接）",
             "false unless LAN sharing intended",
             "false，除非有意共享给局域网",
             "True exposes the proxy over Wi-Fi.",
             "true 会经 Wi-Fi 暴露代理。", "exposes"),
      ), "https://egernapp.com/docs/configuration/proxies/", "2.22.0",
      "https://apps.apple.com/us/app/egern/id1616105820")
_reg2("clash-mi", "Clash Mi",
      ("ios", "android", "macos", "windows", "linux"), ("mihomo",),
      _DESKTOP_CAPTURE + (
          _s("clashmi-tun-overwrite", "Core Settings TUN overwrite",
             "核心设置 TUN 覆写",
             "Overwrite ON + TUN enabled if subscription lacks TUN; "
             "OFF if TUN comes from subscription",
             "订阅没 TUN 就开覆写+TUN；订阅自带 TUN 就关覆写",
             "Wrong combo: connected but zero traffic.",
             "组合错了：连上但没流量。", "breaks"),
          _s("clashmi-panel-secret", "Panel secret / non-local panel",
             "面板密钥 / 非本地面板",
             "Never share the secret; non-local access OFF unless needed",
             "绝不分享密钥；非本地访问不用就关",
             "Panel access controls the whole core.",
             "面板访问能控制整个核心。", "exposes"),
          _s("clashmi-hwid", "X-HWID", "X-HWID（硬件标识）",
             "OFF unless provider requires it",
             "关，除非服务商要求",
             "Sends a hardware-derived ID to the provider.",
             "把硬件派生标识发给服务商。", "exposes"),
      ), "https://clashmi.app/guide/faq", "1.0.34",
      "https://github.com/KaringX/clashmi/releases")
_reg2("clash-party", "Clash Party (Mihomo Party)",
      ("windows", "macos", "linux"), ("mihomo",),
      _DESKTOP_CAPTURE + (
          _s("party-dns-protect", "DNS Override (DNS Settings page)",
             "DNS 覆写（DNS 设置页）",
             "ON", "开",
             "Otherwise subscription updates overwrite custom DNS.",
             "否则订阅更新会覆盖自定义 DNS。", "leaks"),
          _s("party-ssid-switch", "Auto-Switch Profile by WiFi SSID",
             "按 WiFi SSID 自动切换配置",
             "Know which profile each SSID selects",
             "搞清每个 SSID 选哪个配置",
             "Wrong profile auto-selected per network.",
             "按网络自动选错配置。", "leaks", "community"),
      ), "https://github.com/mihomo-party-org/clash-party", "2.0.5",
      "https://github.com/mihomo-party-org/clash-party/releases")
_reg2("clash-meta-android", "ClashMetaForAndroid", ("android",),
      ("mihomo",),
      _ANDROID_CAPTURE + (
          _s("cmfa-private-bypass", "Bypass Private Network",
             "绕过私有网络",
             "Know its state; interacts with tunnel hotspot routing",
             "搞清它的状态；与隧道热点路由互相影响",
             "Private ranges bypass the tunnel when on.",
             "开着时私有网段绕过隧道。", "leaks", "community"),
          _s("cmfa-age-key", "Age Secret Key",
             "Age 密钥",
             "Never share the secret key", "绝不分享密钥",
             "It decrypts age-encrypted profiles.",
             "它能解密 age 加密的配置。", "exposes", "community"),
      ), "https://github.com/MetaCubeX/ClashMetaForAndroid", "2.11.38",
      "https://github.com/MetaCubeX/ClashMetaForAndroid/releases")
_reg2("surfboard", "Surfboard", ("android",), ("mihomo",),
      _ANDROID_CAPTURE + (
          _s("surfboard-vpn-http", "VPN HTTP Proxy (Android 10+)",
             "VPN HTTP 代理（Android 10+）",
             "ON if USER-AGENT rules are used",
             "用 USER-AGENT 规则就开",
             "USER-AGENT rules only apply via system HTTP proxy, "
             "not UDP/DNS tunnel traffic.",
             "USER-AGENT 规则只经系统 HTTP 代理生效，不管 UDP/DNS。",
             "breaks"),
          _s("surfboard-dns-server", "dns-server in profile",
             "配置里的 dns-server",
             "No leading 'system' resolver",
             "不要把 system 解析器放第一位",
             "system first can leak to the local resolver.",
             "system 在前可能泄漏到本地解析器。", "leaks"),
      ), "https://getsurfboard.com/docs/", "2.37.0",
      "https://getsurfboard.com/docs/changelog/")
_reg2("v2rayng", "v2rayNG", ("android",), ("xray",),
      _ANDROID_CAPTURE + (
          _s("v2rayng-autoconnect", "Auto-connect VPN on boot",
             "开机自动连接 VPN",
             "ON for always-on protection", "要常开保护就开",
             "Off leaves an unproxied window after reboot.",
             "关着重启后有一段裸奔窗口。", "leaks", "community"),
          _s("v2rayng-sub-headers", "Subscription custom HTTP headers",
             "订阅自定义 HTTP 头",
             "No credentials beyond provider need",
             "不要放服务商不需要的凭据",
             "Shared backups leak Authorization/X-hwid headers.",
             "分享备份会泄漏 Authorization/X-hwid 头。",
             "exposes", "community"),
      ), "https://github.com/2dust/v2rayNG", "2.3.15",
      "https://github.com/2dust/v2rayNG/releases")
_reg2("husi", "Husi", ("android", "windows", "macos", "linux"),
      ("sing-box",),
      _ANDROID_CAPTURE + _DESKTOP_CAPTURE + (
          _s("husi-append-http", "Append HTTP Proxy bypass list",
             "附加 HTTP 代理绕过名单",
             "Empty = built-in bypass; '#' = none; know which",
             "空=内置绕过；#=无绕过；搞清是哪个",
             "Bypass entries go direct.", "绕过名单里的流量直连。",
             "leaks"),
          _s("husi-ca", "Certificate Authority choice / ca.pem",
             "证书颁发机构选择 / ca.pem",
             "No planted ca.pem in app data dir",
             "应用数据目录不要有来历不明的 ca.pem",
             "A ca.pem there is auto-loaded into trusted roots: "
             "planted file = MITM trust.",
             "那里的 ca.pem 会自动进信任根：被放文件等于 MITM 信任。",
             "exposes"),
          _s("husi-daemon", "Desktop TUN daemon (husi-core)",
             "桌面 TUN 守护进程（husi-core）",
             "Installed and updated with the app",
             "随应用一起安装并更新",
             "Without it desktop falls back to unprivileged local "
             "proxy; stale daemon runs old privileged core.",
             "没有它桌面回退到无特权本地代理；守护进程旧了跑的是"
             "旧特权核心。", "breaks"),
      ), "https://github.com/xchacha20-poly1305/husi", "2.4.9",
      "https://github.com/xchacha20-poly1305/husi/releases")
_reg2("karing", "Karing",
      ("ios", "android", "macos", "windows", "linux"), ("sing-box",),
      _DESKTOP_CAPTURE + (
          _s("karing-app-rules", "App routing rules across subscriptions",
             "跨订阅的应用路由规则",
             "Know the app-level rule set; it overrides subscription routing",
             "搞清应用层规则集；它覆盖订阅路由",
             "One rule set applies to all subscriptions.",
             "一套规则套用到所有订阅。", "leaks", "community"),
          _s("karing-sharing", "Network sharing (SOCKS server)",
             "网络共享（SOCKS 服务器）",
             "OFF unless other devices deliberately use it",
             "关，除非有意给其他设备用",
             "Turns the device into a SOCKS server for the LAN.",
             "把设备变成局域网 SOCKS 服务器。", "exposes", "community"),
          _s("karing-source", "Download source", "下载来源",
             "App Store / GitHub releases only; not on Google Play",
             "只从 App Store / GitHub releases 下；不在 Google Play",
             "Play-store 'Karing' is an unrelated app.",
             "Play 商店的 Karing 是无关应用。", "exposes"),
      ), "https://github.com/KaringX/karing", "1.2.28",
      "https://github.com/KaringX/karing/releases")
_reg2("bettbox", "Bettbox",
      ("windows", "macos", "linux", "android"), ("mihomo",),
      _DESKTOP_CAPTURE + _ANDROID_CAPTURE + (
          _s("bettbox-managed", "Managed/preset routing",
             "托管分流 / 预设规则",
             "Know whether preset rules override profile routing",
             "搞清预设规则是否覆盖配置路由",
             "Preset regional rules can silently replace profile intent.",
             "预设地区规则可能悄悄替换配置意图。", "leaks", "community"),
          _s("bettbox-background", "Android background permission",
             "Android 后台权限",
             "Allow background running / battery exemption",
             "允许后台运行 / 电池豁免",
             "Doze killing the app leaves traffic unproxied.",
             "Doze 杀掉应用后流量裸奔。", "leaks", "community"),
      ), "https://github.com/appshubcc/Bettbox", "1.20.4",
      "https://github.com/appshubcc/Bettbox/releases")
_reg2("sparkle", "Sparkle", ("windows", "macos", "linux"), ("mihomo",),
      _DESKTOP_CAPTURE + (
          _s("sparkle-sysproxy-guard", "System-proxy protection switch",
             "系统代理保护开关",
             "ON", "开",
             "Stale system proxy points at a dead core or bypasses.",
             "残留系统代理指向死核心或绕过。", "breaks", "community"),
          _s("sparkle-core-channel", "Core channel (stable/preview/custom)",
             "核心通道（稳定/预览/自定义）",
             "Stable unless testing; custom cores skip service hardening",
             "不用预览就稳定版；自定义核心跳过服务加固",
             "Core version changes independent of profile.",
             "核心版本与配置独立变化。", "breaks", "community"),
      ), "https://github.com/xishang0128/sparkle", "1.26.11",
      "https://github.com/xishang0128/sparkle/releases")
_reg2("v2rayxs", "V2RayXS", ("macos",), ("xray",),
      (
          _s("v2rayxs-mode", "Mode: Global / PAC / Manual / Tun",
             "模式：全局 / PAC / 手动 / Tun",
             "Global or Tun for capture; Manual captures nothing",
             "要接管用全局或 Tun；手动模式不接管",
             "Manual changes no network settings; PAC sends some "
             "traffic direct.", "手动不动网络设置；PAC 部分流量直连。",
             "leaks"),
          _s("v2rayxs-tun", "Tun mode (experimental)",
             "Tun 模式（实验性）",
             "Only with routing-table risk accepted",
             "接受路由表风险才开",
             "Sets default gateway to utun; README warns routing "
             "may be damaged.", "把默认网关设到 utun；README 警告"
             "路由可能损坏。", "breaks"),
      ), "https://github.com/tzmax/V2RayXS", "1.6.4",
      "https://github.com/tzmax/V2RayXS/releases")
_reg2("v2rayu", "V2rayU", ("macos",), ("xray", "sing-box"),
      (
          _s("v2rayu-tun-ipv6", "TUN IPv6", "TUN IPv6",
             "Match node/config v6 handling (default off)",
             "和节点/配置的 v6 处理一致（默认关）",
             "Mismatch bypasses or breaks IPv6.",
             "不一致会绕过或弄坏 IPv6。", "leaks", "community"),
          _s("v2rayu-tun-default", "TUN unmatched-traffic default exit",
             "TUN 未匹配流量默认出口",
             "Proxy, unless direct is deliberate",
             "走代理，除非有意直连",
             "Direct default leaks everything unmatched.",
             "默认直连会漏掉全部未匹配流量。", "leaks", "community"),
          _s("v2rayu-backup", "Config backup zip", "配置备份 zip",
             "Treat as credential file", "当凭据文件保管",
             "Contains nodes, subscriptions and settings.",
             "含节点、订阅和设置。", "exposes", "community"),
      ), "https://github.com/yanue/V2rayU", "5.4.1",
      "https://github.com/yanue/V2rayU/releases")
_reg2("clashx-meta", "ClashX Meta", ("macos",), ("mihomo",),
      (
          _s("clashx-general", "Generated config.yaml General section",
             "生成的 config.yaml General 段",
             "Edit ports in generated config.yaml, not the profile; relaunch",
             "端口改生成的 config.yaml，不要改订阅配置；改完重启",
             "General in subscription config is ignored by the app.",
             "订阅配置里的 General 被应用忽略。", "breaks"),
          _s("clashx-ignore-list", "Proxy ignore list",
             "代理忽略名单",
             "Minimal; listed hosts bypass system proxy",
             "尽量少；名单内主机绕过系统代理",
             "~/.config/clash/proxyIgnoreList.plist bypasses capture.",
             "~/.config/clash/proxyIgnoreList.plist 绕过接管。", "leaks"),
      ), "https://github.com/MetaCubeX/ClashX.Meta", "1.4.48",
      "https://github.com/MetaCubeX/ClashX.Meta/releases")
_reg2("openclash", "OpenClash (OpenWrt)", ("router",), ("mihomo",),
      _ROUTER_CAPTURE + (
          _s("openclash-ipv6", "Proxy IPv6 Traffic / IPv6 Proxy Mode vs Running Mode",
             "代理 IPv6 流量 / IPv6 代理模式与运行模式",
             "Consistent with transparent-proxy mode",
             "和透明代理模式一致",
             "IPv6 on with v4-only capture leaks LAN v6.",
             "只接管 v4 却开 IPv6，局域网 v6 泄漏。", "leaks"),
      ), "https://github.com/vernesong/OpenClash", "0.48.002",
      "https://github.com/vernesong/OpenClash/releases")
# Tier2 verified_up_to pass 2026-12-15 (official release records
# fetched live that day): PassWall 26.12.13-1 and PassWall2
# 26.12.1-1 (Openwrt-Passwall GitHub releases; PassWall2 release
# body names the version, PassWall's newest release badge does),
# Nikki v1.27.0 (nikkinikki-org releases, Full Changelog
# v1.26.2...v1.27.0; README still lists Profile Mixin and
# Redirect/TPROXY/TUN), Throne 1.4.6 (throneproj releases/latest;
# notes confirm rule-based routing profiles and unsigned macOS
# build). Shadowrocket (Tier1) stays empty: App Store 2.2.93
# fetched live 2026-12-15 still does not name the recorded
# config-mode / IPv6 toggles and no official manual exists.
_reg2("passwall", "PassWall (OpenWrt)", ("router",),
      ("xray", "sing-box"), _ROUTER_CAPTURE,
      "https://github.com/Openwrt-Passwall/openwrt-passwall",
      "26.12.13-1",
      "https://github.com/Openwrt-Passwall/openwrt-passwall/releases")
_reg2("passwall2", "PassWall2 (OpenWrt)", ("router",),
      ("xray", "sing-box"),
      _ROUTER_CAPTURE + (
          _s("passwall2-transparent", "Enable transparent proxy",
             "启用透明代理",
             "ON for LAN capture", "要接管局域网就开",
             "Off = only explicit SOCKS/HTTP clients proxied.",
             "关 = 只有显式 SOCKS/HTTP 客户端走代理。", "leaks"),
      ), "https://github.com/Openwrt-Passwall/openwrt-passwall2",
      "26.12.1-1",
      "https://github.com/Openwrt-Passwall/openwrt-passwall2/releases")
_reg2("ssr-plus", "SSR-Plus (OpenWrt)", ("router",),
      ("xray", "mihomo", "shadowsocks"),
      _ROUTER_CAPTURE + (
          _s("ssrplus-fw", "Transparent proxy build (iptables vs nftables)",
             "透明代理构建（iptables 还是 nftables）",
             "Match firmware firewall (fw3/fw4)",
             "和固件防火墙一致（fw3/fw4）",
             "Wrong choice: transparent proxy silently not capturing.",
             "选错：透明代理悄悄不接管。", "breaks"),
          _s("ssrplus-dns-components", "DNS components compiled in",
             "编译进的 DNS 组件",
             "One deliberate anti-poisoning path (ChinaDNS-NG/MosDNS/DNS2TCP)",
             "一条有意的防污染路径（ChinaDNS-NG/MosDNS/DNS2TCP）",
             "None included = dnsmasq upstream leak/poisoning.",
             "一个都没编 = dnsmasq 上游泄漏/污染。", "leaks"),
      ), "https://github.com/fw876/helloworld", "198",
      "https://github.com/fw876/helloworld/releases")
_reg2("nikki", "Nikki (OpenWrt)", ("router",), ("mihomo",),
      _ROUTER_CAPTURE + (
          _s("nikki-mixin", "Profile Mixin", "配置 Mixin（混入）",
             "Mixin must not override dns/tun sections unintentionally",
             "Mixin 不要无意覆盖 dns/tun 段",
             "Subscription + mixin conflict re-opens leaks.",
             "订阅+mixin 冲突会重新打开泄漏。", "leaks", "community"),
          _s("nikki-modules", "Kernel modules (kmod-nft-tproxy/tun)",
             "内核模块（kmod-nft-tproxy/tun）",
             "Installed for the chosen mode",
             "按所选模式装好",
             "Missing module = capture failure.",
             "缺模块 = 接管失败。", "breaks", "community"),
      ), "https://github.com/nikkinikki-org/OpenWrt-nikki", "1.27.0",
      "https://github.com/nikkinikki-org/OpenWrt-nikki/releases")
_reg2("daed", "daed (dae dashboard)", ("linux",), ("xray",),
      (
          _s("daed-sleep", "Stop proxy before sleep/network switch",
             "休眠/换网络前停代理",
             "Stop first, per official warning",
             "按官方警告先停",
             "Official docs warn of connectivity loss needing reboot.",
             "官方文档警告可能断网需重启。", "breaks"),
          _s("daed-docker", "Docker privilege (privileged/host network)",
             "Docker 特权（privileged/宿主网络）",
             "Only with host-root equivalence understood",
             "理解等同宿主 root 才这样跑",
             "eBPF capture needs it; container is effectively host-root.",
             "eBPF 接管需要它；容器等同宿主 root。", "exposes"),
          _s("daed-dashboard", "Dashboard bind (localhost:2023)",
             "面板绑定（localhost:2023）",
             "Localhost only unless authenticated LAN access intended",
             "只绑本地，除非有意带认证开放局域网",
             "Panel controls the proxy.", "面板能控制代理。", "exposes",
             "inferred"),
      ), "https://github.com/daeuniverse/daed", "",
      "https://github.com/daeuniverse/daed/releases")
_reg2("exclave", "Exclave", ("android",), ("xray",),
      _ANDROID_CAPTURE + (
          _s("exclave-flavor", "Build flavor (default vs legacy)",
             "构建版本（默认还是 legacy）",
             "Default on modern devices; legacy only for old Android",
             "新设备用默认版；legacy 只给旧 Android",
             "Legacy on new devices may misbehave (official README).",
             "legacy 在新设备上可能异常（官方 README）。", "breaks"),
          _s("exclave-source", "APK source / signing cert",
             "APK 来源 / 签名证书",
             "GitHub/F-Droid only; verify published signing SHA-256",
             "只从 GitHub/F-Droid 下；核对公布的签名 SHA-256",
             "Mirror APK substitution.", "镜像 APK 被替换。", "exposes"),
      ), "https://github.com/ExclaveNetwork/Exclave", "0.17.81",
      "https://github.com/ExclaveNetwork/Exclave/releases")
_reg2("wireguard", "WireGuard (official app)",
      ("ios", "android", "windows", "macos"), ("wireguard",),
      (
          _s("wg-allowedips", "AllowedIPs in tunnel config",
             "隧道配置里的 AllowedIPs",
             "0.0.0.0/0 + ::/0 for full tunnel; narrower = split by design",
             "全隧道用 0.0.0.0/0 + ::/0；更窄就是有意分流",
             "Missing ::/0 leaks IPv6 outside the tunnel.",
             "缺 ::/0，IPv6 在隧道外泄漏。", "leaks"),
          _s("wg-dns", "DNS in tunnel config", "隧道配置里的 DNS",
             "Resolver reachable through the tunnel",
             "解析器经隧道可达",
             "No DNS / local DNS leaks lookups.",
             "没 DNS 或本地 DNS 会泄漏查询。", "leaks"),
          _s("wg-ondemand", "On-demand / always-on activation",
             "按需 / 常开激活",
             "ON for always-on protection where platform supports it",
             "平台支持就开常开保护",
             "Tunnel down after reboot/network change = direct.",
             "重启/换网络后隧道没起 = 直连。", "leaks", "inferred"),
      ), "https://www.wireguard.com/install/", "",
      "https://www.wireguard.com/repositories/")
_reg2("amneziawg", "AmneziaWG",
      ("ios", "android", "windows", "macos"), ("wireguard",),
      (
          _s("awg-conf-format", "Config format (.conf only)",
             "配置格式（只收 .conf）",
             "Import .conf, not vpn:// link",
             "导入 .conf，不要 vpn:// 链接",
             "Falling back to plain WireGuard loses obfuscation params.",
             "退回普通 WireGuard 会丢混淆参数。", "leaks", "community"),
          _s("awg-allowedips", "AllowedIPs in tunnel config",
             "隧道配置里的 AllowedIPs",
             "0.0.0.0/0 + ::/0 for full tunnel",
             "全隧道用 0.0.0.0/0 + ::/0",
             "Missing ::/0 leaks IPv6.", "缺 ::/0 漏 IPv6。", "leaks"),
      ), "https://amnezia.org/blog/when-to-use-amneziawg-app-instead-of-amnezia-vpn")
_reg2("amneziavpn", "AmneziaVPN",
      ("ios", "android", "windows", "macos", "linux"), ("wireguard",),
      _DESKTOP_CAPTURE[:1] + (
          _s("amnezia-split", "Split tunnelling (site/app lists)",
             "分流隧道（站点/应用名单）",
             "No excluded app/site unless deliberate; iOS/macOS: no per-app",
             "没有有意排除的应用/站点；iOS/macOS 无分应用",
             "Excluded apps/sites bypass; assuming per-app on iOS fails.",
             "被排除的绕过；以为 iOS 有分应用会落空。", "leaks"),
          _s("amnezia-protocol", "Protocol per connection",
             "每连接的协议",
             "AmneziaWG where obfuscation needed, not plain WireGuard",
             "需要混淆处用 AmneziaWG，不要普通 WireGuard",
             "Protocol choice changes fingerprint/capture.",
             "协议选择改变指纹/接管。", "leaks", "community"),
      ), "https://github.com/amnezia-vpn/amnezia-client", "5.1.1",
      "https://github.com/amnezia-vpn/amnezia-client/releases")
_reg2("happ", "Happ",
      ("ios", "android", "windows", "macos", "linux"), ("xray",),
      _IOS_CAPTURE[:2] + _ANDROID_CAPTURE + _DESKTOP_CAPTURE[:1] + (
          _s("happ-source", "Download source", "下载来源",
             "Official site/GitHub links only; store availability varies",
             "只从官网/GitHub 链接下；商店可用性因地区而异",
             "Look-alike builds circulate.", "有仿冒构建流通。",
             "exposes", "community"),
      ), "https://github.com/HappDev/happ_su")
_reg2("potatso", "Potatso", ("ios",), ("mihomo",),
      _IOS_CAPTURE + (
          _s("potatso-identity", "App identity", "应用身份",
             "Current App Store Potatso, not the archived open-source one",
             "用现行 App Store 版 Potatso，不是已归档的开源版",
             "Old open-source Potatso is unmaintained and a different app.",
             "旧开源 Potatso 已停维护，是另一个应用。",
             "breaks", "community"),
      ), "https://apps.apple.com/us/app/potatso/id1239860606", "3.5.0",
      "https://www.potatso.com/ios")
_reg2("fair-vpn", "Fair VPN", ("ios", "macos"), ("xray",),
      _IOS_CAPTURE + (
          _s("fair-identity", "App identity", "应用身份",
             "UltraReach Fair VPN; Android same-name app is a different dev",
             "UltraReach 的 Fair VPN；Android 同名应用是另一开发者",
             "Do not count/transfer settings across them.",
             "不要把两者混为一谈或迁移设置。", "breaks", "community"),
      ), "https://apps.apple.com/us/app/fair-vpn/id1533873488", "1.3.4",
      "https://apps.apple.com/us/app/fair-vpn/id1533873488")
_reg2("napsternetv", "NapsternetV / Npv Tunnel", ("ios", "android"),
      ("xray", "hysteria2", "wireguard"),
      _IOS_CAPTURE[:2] + _ANDROID_CAPTURE + (
          _s("npv-no-servers", "No bundled servers", "不带服务器",
             "Bring your own config; no default node trust",
             "自备配置；不要信任默认节点",
             "Client ships no servers; imported config decides trust.",
             "客户端不带服务器；导入配置决定信任。", "exposes",
             "community"),
      ), "https://play.google.com/store/apps/details?id=com.napsternetlabs.napsternetv")
_reg2("throne", "Throne", ("windows", "linux", "macos"),
      ("sing-box", "xray"),
      _DESKTOP_CAPTURE + (
          _s("throne-routing-profile", "Rule-based routing profile",
             "规则路由配置",
             "Routing profile separate from node profile; keep aligned",
             "路由配置与节点配置分开；保持一致",
             "Stale routing profile silently changes split behaviour.",
             "旧路由配置悄悄改变分流。", "leaks", "community"),
          _s("throne-macos-signing", "macOS unsigned build / setuid core",
             "macOS 未签名构建 / setuid 核心",
             "Only from official repo/Homebrew cask",
             "只从官方仓库/Homebrew cask 下",
             "Quarantine removal + privileged core: source trust is total.",
             "去隔离+特权核心：来源信任是全部。", "exposes", "community"),
      ), "https://github.com/throneproj/Throne", "1.4.6",
      "https://github.com/throneproj/Throne/releases")


CLIENT_NAMES = tuple(CLIENTS)

_BROWSER_WEBRTC = _s(
    "browser-webrtc", "Browser WebRTC host candidates",
    "浏览器 WebRTC host 候选",
    "Chrome: WebRTC IP handling policy = disable non-proxied "
    "UDP; Firefox: media.peerconnection.ice.no_host = true "
    "(or disable peerconnection if calls are not needed)",
    "Chrome：WebRTC IP 处理策略设为 disable non-proxied UDP；"
    "Firefox：media.peerconnection.ice.no_host = true"
    "（不需要通话可直接关 peerconnection）",
    "WebRTC enumerates local/TUN interface addresses as host "
    "candidates and hands them to pages/peers; the proxy config "
    "cannot stop the browser doing this, and the TUN address "
    "itself becomes a recognisable trait even when traffic is "
    "captured.",
    "WebRTC 会枚举本地/TUN 网卡地址作 host 候选交给网页/对方；"
    "代理配置管不了浏览器这样做，即使流量被接管，TUN 地址"
    "本身也会成为可识别特征。",
    "leaks", "community")

_PLATFORM_SETTINGS: dict[str, tuple[Setting, ...]] = {
    "ios": _IOS_NE_SETTINGS,
    "android": (
        _s("android-always-on", "Always-on VPN", "常开 VPN",
           "ON, plus 'Block connections without VPN'",
           "开，并开「无 VPN 时阻断连接」",
           "Fail-closed: tunnel drops block traffic instead of "
           "leaking direct.", "断开即阻断：隧道掉了拦流量，不悄悄直连。",
           "leaks"),
        _s("android-private-dns", "Android Private DNS",
           "Android 私人 DNS",
           "OFF or Automatic; never a fixed plain provider that "
           "bypasses the tunnel DNS",
           "关或自动；不要固定一个绕过隧道 DNS 的服务商",
           "Private DNS (DoT) can resolve outside the config's DNS "
           "rules.", "私人 DNS（DoT）可能在配置 DNS 规则外解析。",
           "leaks", "community"),
        _s("android-battery", "Battery optimization exemption",
           "电池优化豁免",
           "Exempt the client app",
           "把客户端加入豁免",
           "Aggressive OEM battery killers stop the tunnel in the "
           "background; traffic falls back direct.",
           "激进的厂商省电会杀后台隧道；流量回退直连。",
           "leaks", "community"),
    ),
    "windows": (
        _s("win-admin", "Run as administrator / service mode",
           "管理员运行 / 服务模式",
           "Required for TUN; not needed for system-proxy mode",
           "TUN 需要；系统代理模式不需要",
           "TUN driver and route changes need elevation; without it "
           "capture half-applies.", "TUN 驱动和路由修改需要提权；没有就半生效。",
           "breaks"),
        _s("win-firewall", "Windows Firewall prompt",
           "Windows 防火墙弹窗",
           "Allow on private networks only",
           "只允许专用网络",
           "Allowing on public networks exposes local proxy ports "
           "on café Wi-Fi.", "在公用网络允许，会在咖啡馆 Wi-Fi 暴露本地代理端口。",
           "exposes", "community"),
        _BROWSER_WEBRTC,
    ),
    "macos": (
        _s("macos-system-proxy", "System proxy vs TUN/enhanced",
           "系统代理还是 TUN/增强模式",
           "TUN/enhanced for full capture",
           "要全接管用 TUN/增强模式",
           "System proxy misses UDP and apps ignoring proxy "
           "settings.", "系统代理漏 UDP 和不理代理设置的应用。", "leaks"),
        _BROWSER_WEBRTC,
    ),
    "linux": (
        _s("linux-caps", "TUN privileges (root / CAP_NET_ADMIN)",
           "TUN 权限（root / CAP_NET_ADMIN）",
           "Grant the core the capability or run the service as root",
           "给核心授权或以 root 跑服务",
           "Without it TUN fails to start or routes are missing.",
           "没有它 TUN 起不来或路由缺失。", "breaks"),
        _s("linux-resolved", "systemd-resolved / /etc/resolv.conf",
           "systemd-resolved / /etc/resolv.conf",
           "Point system DNS at the core's DNS inbound",
           "把系统 DNS 指向核心的 DNS 入站",
           "Otherwise local apps resolve outside the config rules.",
           "否则本地应用在配置规则外解析。", "leaks", "community"),
        _BROWSER_WEBRTC,
    ),
    "router": CLIENTS["openwrt"].settings,
}

_SERVER_SETTINGS: tuple[Setting, ...] = (
    _s("server-firewall", "Server firewall: only proxy + SSH ports",
       "服务器防火墙：只开代理 + SSH 端口",
       "Close everything else; SSH key-only",
       "其他全关；SSH 只用密钥",
       "Extra open ports fingerprint the box as a proxy server "
       "and invite scanning.",
       "多开的端口会把机器标记成代理服务器，招扫描。", "exposes"),
    _s("server-time", "Server clock (NTP) synced",
       "服务器时钟（NTP）同步", "ON", "开",
       "Reality/TLS and some protocols fail or look anomalous "
       "with a skewed clock.", "时钟偏了 Reality/TLS 和部分协议会失败或显得异常。",
       "breaks"),
    _s("server-ipv6", "Server IPv6 egress decided",
       "服务器 IPv6 出口想清楚",
       "Know whether egress is v4, v6, or both; match client config",
       "搞清出口是 v4、v6 还是双栈；和客户端配置一致",
       "Mismatch leaks the family the config does not route.",
       "不一致就泄漏配置没路由的那个地址族。", "leaks", "community"),
)


# ---------------------------------------------------------------------------
# Platform/client-aware audit
# ---------------------------------------------------------------------------

# code -> (severity, title_en, title_zh, problem_en, problem_zh,
#          fix_en, fix_zh, example)
CLIENT_CHECK_DEFS: dict[str, tuple] = {}


def _def(code, sev, ten, tzh, pen, pzh, fen, fzh, ex=""):
    CLIENT_CHECK_DEFS[code] = (sev, ten, tzh, pen, pzh, fen, fzh, ex)


_def("client/platform-mismatch", "warn",
     "Client does not run on this platform",
     "这个客户端不在这个平台上运行",
     "The declared client is not available for the declared "
     "platform, so app-level guidance would be wrong.",
     "声明的客户端在这个平台上不存在，应用层指导会出错。",
     "Pick the client/platform pair you actually use.",
     "选你实际用的客户端/平台组合。")
_def("client/core-mismatch", "warn",
     "Client does not consume this config format",
     "这个客户端不吃这种配置格式",
     "The declared client does not read this core's config format; "
     "importing it will fail or silently drop fields.",
     "声明的客户端不读这个核心的配置格式；导入会失败或悄悄丢字段。",
     "Generate/convert for the client's core, or pick the right client.",
     "为客户端的核心生成/转换，或选对客户端。")
_def("client/ios-process-rules", "warn",
     "Process rules do not work on iOS",
     "进程规则在 iOS 上不生效",
     "iOS Network Extension cannot see which app sent traffic, so "
     "process_name/process_path rules never match there.",
     "iOS 网络扩展看不到流量来自哪个应用，process_name/process_path "
     "规则永远匹配不上。",
     "Replace process rules with domain/IP rules on iOS.",
     "iOS 上把进程规则换成域名/IP 规则。",
     '{"domain_suffix": ["example.com"], "outbound": "proxy"}')
_def("client/ios-route-address", "info",
     "TUN route_address on iOS: check enforceRoutes",
     "iOS 上 TUN 有 route_address：检查 enforceRoutes",
     "route_address plus the app's Enforce Routes toggle interact: "
     "with no route_address, enforceRoutes ON can kill all "
     "networking; with one, verify on device.",
     "route_address 和应用的强制路由开关互相影响：没有 "
     "route_address 时打开强制路由可能全断网；有的话上机实测。",
     "Keep enforceRoutes OFF unless the config was built and "
     "tested for it.", "除非配置为它设计并实测过，否则关强制路由。")
_def("client/ios-loopback-address", "warn",
     "tun.loopback_address is rejected in App Store builds",
     "App Store 版会拒绝 tun.loopback_address",
     "Since sing-box 1.14.9, iOS/tvOS App Store builds (sing-box MT) "
     "reject tun.loopback_address; the profile will not start there "
     "even though the same config is valid on desktop/Android.",
     "sing-box 1.14.9 起，iOS/tvOS App Store 版（sing-box MT）会"
     "拒绝 tun.loopback_address；同一份配置在桌面/Android 合法，"
     "在那里却起不来。",
     "Remove loopback_address for App Store clients, or keep a "
     "separate profile without it.",
     "App Store 客户端删掉 loopback_address，或单独维护一份没有它"
     "的配置。")
_def("client/ios-strict-route", "info",
     "strict_route is not an Apple-platform option",
     "strict_route 不是苹果平台选项",
     "strict_route/auto_detect_interface are no-ops on iOS; do not "
     "rely on them for leak protection there.",
     "strict_route/auto_detect_interface 在 iOS 上是空操作；"
     "别指望它们在 iOS 防泄漏。",
     "Rely on TUN + DNS rules + app tunnel settings on iOS.",
     "iOS 上靠 TUN + DNS 规则 + 应用隧道设置。")
_def("client/ios-clash-api", "warn",
     "Clash API controller exposed on iOS",
     "iOS 上暴露了 Clash API 控制器",
     "A clash_api/external-controller on iOS is an unnecessary "
     "local control surface; mode state also persists in cache.db "
     "and is easy to forget.",
     "iOS 上的 clash_api/外部控制器是不必要的本地控制面；模式状态"
     "还存在 cache.db 里，容易忘。",
     "Remove clash_api on iOS unless you actively use a dashboard.",
     "iOS 上不用面板就删掉 clash_api。")
_def("client/ios-system-http-proxy", "warn",
     "System HTTP proxy bypasses TUN/FakeIP on iOS",
     "iOS 系统 HTTP 代理绕过 TUN/FakeIP",
     "tun.platform.http_proxy lets apps bypass the TUN/FakeIP path "
     "via HTTP CONNECT; direct-outbound resolution can then send "
     "CN queries to foreign DNS and break split DNS.",
     "tun.platform.http_proxy 让应用经 HTTP CONNECT 绕过 "
     "TUN/FakeIP；直连解析可能把国内查询送到国外 DNS，破坏分流 DNS。",
     "Remove platform.http_proxy unless a specific app needs it.",
     "没有特定应用需要就删掉 platform.http_proxy。")
_def("client/android-package-rules", "info",
     "Package rules need per-app capture on Android",
     "Android 包名规则需要分应用接管配合",
     "package_name rules only see traffic the tunnel captures; "
     "per-app exclusions in the client bypass them entirely.",
     "package_name 规则只看得到 隧道接管的流量；客户端分应用排除"
     "会完全绕过。",
     "Keep per-app mode on all-apps, or align exclusions with rules.",
     "分应用保持全部应用，或让排除名单和规则一致。")
_def("client/desktop-no-tun", "info",
     "No TUN inbound: capture depends on system proxy",
     "没有 TUN 入站：接管靠系统代理",
     "On desktop without TUN, only apps honouring the system proxy "
     "are captured; UDP, games and CLI tools go direct.",
     "桌面没有 TUN，只有认系统代理的应用被接管；UDP、游戏、"
     "命令行工具直连。",
     "Enable TUN mode in the client (service/admin) for full "
     "capture, or accept the gap deliberately.",
     "在客户端开 TUN 模式（服务/管理员）全接管，或有意接受缺口。")
_def("client/windows-tun-no-strict-route", "warn",
     "Windows TUN without strict_route: multihomed DNS can leak",
     "Windows TUN 未开 strict_route：多宿主 DNS 可能泄漏",
     "On Windows, strict_route/strict-route adds WFP/firewall rules "
     "blocking DNS leaks from Windows multihomed resolution; without "
     "it, queries can leave via the physical interface despite TUN.",
     "Windows 上 strict_route/strict-route 会加 WFP/防火墙规则，"
     "堵多宿主解析的 DNS 泄漏；不开，查询可能绕过 TUN 从物理"
     "网卡出去。",
     "Set strict_route (sing-box) / strict-route (mihomo) true with "
     "auto_route/auto-route on Windows.",
     "Windows 上 auto_route/auto-route 开启时把 strict_route"
     "（sing-box）/ strict-route（mihomo）设为 true。",
     '"strict_route": true')
_def("client/macos-tun-device-name", "warn",
     "macOS TUN device name must start with utun",
     "macOS TUN 设备名必须以 utun 开头",
     "macOS only allows TUN interface names starting with utun; a "
     "custom device/interface_name like tun0 or Mihomo fails to "
     "start or is ignored on macOS.",
     "macOS 只允许 utun 开头的 TUN 接口名；tun0、Mihomo 这类"
     "自定义 device/interface_name 在 macOS 上起不来或被忽略。",
     "Rename the TUN device to utunNN, or omit the name and let the "
     "core pick.",
     "把 TUN 设备名改成 utunNN，或不写名字让核心自动选。",
     "tun:\n  device: utun123")
_def("client/desktop-listen-lan", "warn",
     "Local proxy listens on LAN on desktop",
     "桌面本地代理监听局域网",
     "A mixed/socks/http inbound bound to 0.0.0.0 exposes your "
     "proxy to the whole LAN.",
     "mixed/socks/http 入站绑 0.0.0.0，把代理暴露给整个局域网。",
     "Bind 127.0.0.1 unless other devices deliberately use it.",
     "没有其他设备要用就绑 127.0.0.1。",
     '{"type": "mixed", "listen": "127.0.0.1", "listen_port": 2080}')
_def("client/router-no-dns-hijack", "warn",
     "Router config without DNS hijack/redirect",
     "路由器配置没有 DNS 劫持/重定向",
     "LAN devices with hardcoded DNS bypass the core unless port "
     "53 is redirected into it.",
     "写死 DNS 的局域网设备，不重定向 53 端口就绕过核心。",
     "Add DNS hijack in the core and/or redirect LAN port 53 on "
     "the router.", "在核心加 DNS 劫持，和/或在路由器重定向局域网 53 端口。")
_def("client/router-listen-loopback", "warn",
     "Router inbound only on loopback",
     "路由器入站只绑回环",
     "A transparent-proxy inbound bound to 127.0.0.1 cannot receive "
     "LAN traffic on a router.",
     "透明代理入站绑 127.0.0.1，在路由器上接不到局域网流量。",
     "Bind the LAN-facing inbound to the LAN address or 0.0.0.0 "
     "with firewall rules.", "局域网入站绑 LAN 地址或 0.0.0.0 并配防火墙。")
_def("client/kb-stale", "info",
     "Client version is newer than the verified knowledge base",
     "客户端版本比已验证知识库新",
     "Settings guidance was verified up to an older client "
     "version; toggles may have moved, renamed, or changed defaults.",
     "设置指导只验证到较旧的客户端版本；开关可能已移动、改名或改默认值。",
     "Check the client changelog for setting changes; treat guide "
     "items as hints until re-verified.",
     "查客户端 changelog 的设置变更；重新验证前把指南当提示。")
_def("client/deprecated-setting", "warn",
     "Deprecated/removed field for this client version",
     "该客户端版本已弃用/移除的字段",
     "A field/setting in this config was deprecated or removed in "
     "the declared client/core version; it may be silently ignored.",
     "配置里的字段/设置在声明的客户端/核心版本已弃用或移除；"
     "可能被静默忽略。",
     "Migrate to the replacement named in the changelog.",
     "按 changelog 迁移到替代字段。")
_def("client/implicit-defaults", "info",
     "Config relies on client defaults that could be explicit",
     "配置依赖本可写明的客户端默认值",
     "Principle: anything settable in the config file should be "
     "set there explicitly, so a client default change cannot "
     "silently change behaviour. This config leaves key behaviour "
     "to client defaults.",
     "原则：能在配置文件里设的就写进配置文件，不靠客户端默认值，"
     "免得客户端改默认值时行为悄悄变。这份配置有关键行为靠默认值。",
     "Write the listed fields explicitly (generator does this).",
     "把列出的字段写明（生成器已这样做）。")
_def("client/settings-reminder", "info",
     "App/OS settings outside the config decide the rest",
     "配置之外的应用/系统设置决定剩下的事",
     "This audit reads the config file only. Client toggles "
     "(tunnel mode, per-app, DNS, IPv6) can override it; run "
     "`ai-proxy-doctor guide` for the checklist.",
     "本审计只读配置文件。客户端开关（隧道模式、分应用、DNS、IPv6）"
     "能覆盖它；跑 `ai-proxy-doctor guide` 看清单。",
     "Follow the guide checklist, then verify with `live`.",
     "照指南清单设置，再用 `live` 实测。")


def _walk_rules(config: Any) -> list[dict]:
    rules: list[dict] = []
    if isinstance(config, dict):
        route = config.get("route")
        if isinstance(route, dict) and isinstance(route.get("rules"), list):
            rules += [r for r in route["rules"] if isinstance(r, dict)]
        dns = config.get("dns")
        if isinstance(dns, dict) and isinstance(dns.get("rules"), list):
            rules += [r for r in dns["rules"] if isinstance(r, dict)]
    return rules


def _inbounds(config: Any) -> list[dict]:
    if isinstance(config, dict) and isinstance(config.get("inbounds"), list):
        return [i for i in config["inbounds"] if isinstance(i, dict)]
    return []


def _version_tuple(v: str) -> tuple[int, ...]:
    parts = []
    for piece in str(v).strip().lstrip("vV").split("."):
        digits = "".join(ch for ch in piece if is_ascii_digits(ch))
        parts.append(int(digits) if digits else 0)
    return tuple(parts) or (0,)


def version_newer(a: str, b: str) -> bool:
    """True when version a > b (numeric dotted compare)."""
    ta, tb = _version_tuple(a), _version_tuple(b)
    n = max(len(ta), len(tb))
    return ta + (0,) * (n - len(ta)) > tb + (0,) * (n - len(tb))


# Field/setting lifecycle: (core, field, deprecated_in, removed_in,
# replacement). Version-aware: warn only at/after deprecated_in.
DEPRECATIONS = (
    ("sing-box", "independent_cache", "1.14", "", "cache_file"),
    ("sing-box", "store_rdrc", "1.14", "", "cache_file"),
    ("sing-box", "dns.fakeip", "1.12", "", "dns server type fakeip"),
)

# Official release feeds watched by daily evolution (docs/
# CLIENT-SETTINGS.md sync mechanism). App Store clients have no
# reliable feed: check store version manually on guide updates.
RELEASE_FEEDS = {
    "sing-box": "https://github.com/SagerNet/sing-box/releases",
    "mihomo": "https://github.com/MetaCubeX/mihomo/releases",
    "xray": "https://github.com/XTLS/Xray-core/releases",
    "hysteria2": "https://github.com/HyNetworks/hysteria/releases",
    "clash-verge": "https://github.com/clash-verge-rev/clash-verge-rev/releases",
    "flclash": "https://github.com/concord-net/FlClash/releases",
    "v2rayn": "https://github.com/2dust/v2rayN/releases",
    "nekobox": "https://github.com/MatsuriDayo/NekoBoxForAndroid/releases",
    "hiddify": "https://github.com/hiddify/hiddify-app/releases",
    "clash-party": "https://github.com/mihomo-party-org/clash-party/releases",
    "clash-mi": "https://github.com/KaringX/clashmi/releases",
    "karing": "https://github.com/KaringX/karing/releases",
    "bettbox": "https://github.com/appshubcc/Bettbox/releases",
    "sparkle": "https://github.com/xishang0128/sparkle/releases",
    "throne": "https://github.com/throneproj/Throne/releases",
    "husi": "https://github.com/xchacha20-poly1305/husi/releases",
    "openclash": "https://github.com/vernesong/OpenClash/releases",
    "nikki": "https://github.com/nikkinikki-org/OpenWrt-nikki/releases",
    "passwall": "https://github.com/Openwrt-Passwall/openwrt-passwall/releases",
    "passwall2": "https://github.com/Openwrt-Passwall/openwrt-passwall2/releases",
}


def audit_client(config: Any, core: str,
                 platform: str | None = None,
                 client: str | None = None,
                 client_version: str | None = None) -> list[Finding]:
    """Platform/client-aware findings. Never raises; unknown
    platform/client names yield a mismatch finding, not a crash."""
    findings: list[Finding] = []
    plat = normalize_platform(platform) if platform else None
    cli = CLIENTS.get(client) if client else None

    def add(code: str, path: str = "") -> None:
        sev, ten, _tzh, pen, _pzh, fen, _fzh, ex = CLIENT_CHECK_DEFS[code]
        findings.append(Finding(Severity(sev), code, pen, path, fen,
                                ten, ex))

    if client and cli is None:
        add("client/platform-mismatch")
        return findings
    if cli is not None and plat is not None \
            and plat not in cli.platforms:
        add("client/platform-mismatch")
    if cli is not None and core not in cli.cores \
            and core not in ("auto",) \
            and cli.name not in NON_NATIVE_FORMAT_CLIENTS:
        add("client/core-mismatch")
    if plat is None and cli is not None and len(cli.platforms) == 1:
        plat = cli.platforms[0]
    if plat is None and cli is None:
        return findings

    rules = _walk_rules(config)
    inbounds = _inbounds(config)
    tun = next((i for i in inbounds if i.get("type") == "tun"), None)

    if plat == "ios":
        for r in rules:
            if "process_name" in r or "process_path" in r:
                add("client/ios-process-rules", "route.rules")
                break
        if tun is not None:
            if tun.get("route_address"):
                add("client/ios-route-address", "inbounds.tun")
            if tun.get("loopback_address") and core == "sing-box":
                add("client/ios-loopback-address", "inbounds.tun")
            if tun.get("strict_route") or \
                    (isinstance(config, dict)
                     and isinstance(config.get("route"), dict)
                     and config["route"].get("auto_detect_interface")):
                add("client/ios-strict-route", "inbounds.tun")
            platform_cfg = tun.get("platform")
            if isinstance(platform_cfg, dict) \
                    and platform_cfg.get("http_proxy"):
                add("client/ios-system-http-proxy", "inbounds.tun.platform")
        if isinstance(config, dict):
            exp = config.get("experimental")
            if isinstance(exp, dict) and exp.get("clash_api"):
                add("client/ios-clash-api", "experimental.clash_api")
    if plat == "android":
        for r in rules:
            if "package_name" in r:
                add("client/android-package-rules", "route.rules")
                break
    server_ctx = is_server_config(config, core)
    if plat in ("windows", "macos", "linux"):
        if core in ("sing-box", "mihomo", "xray") and tun is None \
                and not server_ctx \
                and not (isinstance(config, dict)
                         and isinstance(config.get("tun"), dict)
                         and config["tun"].get("enable")):
            add("client/desktop-no-tun", "inbounds")
        for ib in inbounds:
            if ib.get("type") in ("mixed", "socks", "http") \
                    and ib.get("listen") in ("0.0.0.0", "::"):
                add("client/desktop-listen-lan", "inbounds")
                break
    if plat == "windows":
        mtun = config.get("tun") if isinstance(config, dict) else None
        if core == "sing-box" and tun is not None \
                and tun.get("auto_route") \
                and not tun.get("strict_route"):
            add("client/windows-tun-no-strict-route", "inbounds.tun")
        if core == "mihomo" and isinstance(mtun, dict) \
                and mtun.get("enable") and mtun.get("auto-route") \
                and not mtun.get("strict-route"):
            add("client/windows-tun-no-strict-route", "tun")
    if plat == "macos":
        mtun = config.get("tun") if isinstance(config, dict) else None
        dev = None
        if core == "mihomo" and isinstance(mtun, dict):
            dev = mtun.get("device")
        elif core == "sing-box" and tun is not None:
            dev = tun.get("interface_name")
        if dev and not str(dev).startswith("utun"):
            add("client/macos-tun-device-name", "tun.device")
    if plat == "router":
        has_hijack = any(r.get("action") == "hijack-dns" for r in rules)
        if core == "sing-box" and not has_hijack:
            add("client/router-no-dns-hijack", "route.rules")
        for ib in inbounds:
            if ib.get("listen") == "127.0.0.1" \
                    and ib.get("type") in ("tproxy", "redirect", "tun"):
                add("client/router-listen-loopback", "inbounds")
                break
    if cli is not None and client_version and cli.verified_up_to \
            and version_newer(client_version, cli.verified_up_to):
        add("client/kb-stale")
    if client_version and isinstance(config, dict):
        text_keys = set()
        def _keys(obj, depth=0):
            if depth > 6:
                return
            if isinstance(obj, dict):
                for k, v in obj.items():
                    text_keys.add(str(k))
                    _keys(v, depth + 1)
            elif isinstance(obj, list):
                for v in obj[:50]:
                    _keys(v, depth + 1)
        _keys(config)
        for dep_core, dep_field, dep_in, _removed, _repl in DEPRECATIONS:
            leaf = dep_field.split(".")[-1]
            if dep_core == core and leaf in text_keys \
                    and not version_newer(dep_in, client_version):
                add("client/deprecated-setting", dep_field)
    # Explicit-over-defaults principle: flag reliance on client
    # defaults where the config file can state the behaviour.
    if isinstance(config, dict) and not server_ctx and not (
            cli is not None
            and cli.name in NON_NATIVE_FORMAT_CLIENTS):
        missing = []
        if core == "sing-box":
            dns = config.get("dns") if isinstance(
                config.get("dns"), dict) else {}
            route = config.get("route") if isinstance(
                config.get("route"), dict) else {}
            if not dns.get("final"):
                missing.append("dns.final")
            if not dns.get("strategy"):
                missing.append("dns.strategy")
            if not route.get("final"):
                missing.append("route.final")
            if tun is not None and "auto_route" not in tun:
                missing.append("tun.auto_route")
            if tun is not None and "stack" not in tun:
                missing.append("tun.stack")
        elif core == "mihomo":
            for key in ("mode", "ipv6", "allow-lan", "bind-address",
                        "log-level"):
                if key not in config:
                    missing.append(key)
            dns = config.get("dns") if isinstance(
                config.get("dns"), dict) else {}
            if dns and "enhanced-mode" not in dns:
                missing.append("dns.enhanced-mode")
            if dns and "respect-rules" not in dns:
                missing.append("dns.respect-rules")
        elif core == "xray":
            routing = config.get("routing") if isinstance(
                config.get("routing"), dict) else {}
            if routing and "domainStrategy" not in routing:
                missing.append("routing.domainStrategy")
            dns = config.get("dns") if isinstance(
                config.get("dns"), dict) else {}
            if dns and "queryStrategy" not in dns:
                missing.append("dns.queryStrategy")
        if missing:
            sev, ten, _tz, pen, _pz, fen, _fz, ex = \
                CLIENT_CHECK_DEFS["client/implicit-defaults"]
            findings.append(Finding(
                Severity(sev), "client/implicit-defaults",
                pen + " Missing explicit: " + ", ".join(missing),
                "", fen, ten, ex))
    if cli is not None:
        add("client/settings-reminder")
    return findings


def client_guidance(platform: str | None = None,
                    client: str | None = None,
                    lang: str = "en") -> list[dict[str, str]]:
    """Structured app/OS settings checklist for agent JSON."""
    plat = normalize_platform(platform) if platform else None
    cli = CLIENTS.get(client) if client else None
    if plat is None and cli is not None and len(cli.platforms) == 1:
        plat = cli.platforms[0]
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    if cli is not None and cli.name in NON_NATIVE_FORMAT_CLIENTS:
        out.append({
            "key": "native-format", "scope": "client",
            "setting": "自有配置格式" if lang == "zh" else "Native config format",
            "expect": ("该客户端不直接读取 mihomo/Xray 配置文件；"
                       "核心格式仅作对照，节点/规则需按其自有格式导入"
                       if lang == "zh" else
                       "This client does not read mihomo/Xray config "
                       "files directly; the core format is an analogue "
                       "only -- import nodes/rules in its own format"),
            "why": ("把核心配置当作该客户端配置会误判默认值与入站行为"
                    if lang == "zh" else
                    "Treating a core config as this client's config "
                    "misjudges defaults and inbound behaviour"),
            "danger": "breaks", "evidence": "community",
        })
        seen.add("native-format")

    def emit(settings: tuple[Setting, ...], scope: str) -> None:
        for s in settings:
            if s.key in seen:
                continue
            if plat is not None and s.platforms \
                    and plat not in s.platforms:
                continue
            seen.add(s.key)
            out.append({
                "key": s.key, "scope": scope,
                "setting": s.name_zh if lang == "zh" else s.name_en,
                "expect": s.expect_zh if lang == "zh" else s.expect_en,
                "why": s.why_zh if lang == "zh" else s.why_en,
                "danger": s.danger, "evidence": s.evidence,
            })

    mismatched = cli is not None and plat is not None \
        and plat not in cli.platforms
    if cli is not None:
        emit(cli.settings, f"client:{cli.name}")
    if plat is not None and not mismatched:
        emit(_PLATFORM_SETTINGS.get(plat, ()), f"platform:{plat}")
    emit(_SERVER_SETTINGS, "server")
    return out


# ---------------------------------------------------------------------------
# Guide rendering
# ---------------------------------------------------------------------------

_TROUBLESHOOTING = (
    ("All networking dies after enabling the tunnel",
     "开隧道后全部断网",
     "enforceRoutes with a TUN config lacking route_address.",
     "强制路由 + TUN 没有 route_address。"),
    ("All networking dies after enabling the tunnel",
     "开隧道后全部断网",
     "TUN without service/admin rights, or a conflicting tunnel/"
     "antivirus network filter.",
     "TUN 没服务/管理员权限，或与其它隧道/杀毒网络过滤冲突。"),
    ("Push notifications / passkey prompts delayed",
     "推送 / passkey 弹窗延迟",
     "APNs or Apple domains going through the proxy; exclude APNs "
     "route and keep Apple suffixes direct.",
     "APNs 或 Apple 域名走了代理；排除 APNs 路由，Apple 后缀保持直连。"),
    ("Some apps bypass the proxy",
     "有些应用绕过代理",
     "System-proxy mode (apps ignoring proxy settings), Android "
     "per-app exclusion, or IPv6 traffic outside the tunnel.",
     "系统代理模式（应用不理代理设置）、Android 分应用排除、"
     "或 IPv6 流量在隧道外。"),
    ("DNS leak test shows local ISP resolver",
     "DNS 泄漏测试显示本地运营商解析器",
     "Plain resolver in client DNS settings, Android Private DNS, "
     "router not redirecting port 53, or browser Secure DNS.",
     "客户端 DNS 设置里的明文解析器、Android 私人 DNS、路由器没"
     "重定向 53 端口、或浏览器安全 DNS。"),
    ("Works on Wi-Fi, breaks on cellular (or reverse)",
     "Wi-Fi 正常、移动网络坏（或反过来）",
     "IPv6 prefix differences between networks; config assumes "
     "one family's routing.", "两个网络的 IPv6 前缀不同；配置只假设了一个地址族的路由。"),
    ("WebRTC test shows local/TUN address despite tunnel",
     "隧道开着 WebRTC 测试仍显示本地/TUN 地址",
     "Browser host-candidate enumeration; set the browser WebRTC "
     "IP handling policy (see checklist), config cannot fix it.",
     "浏览器枚举 host 候选；按清单设浏览器 WebRTC IP 处理策略，"
     "配置改不了。"),
    ("LAN devices unreachable with tunnel on",
     "开隧道后局域网设备不可达",
     "Include-all-networks on iOS, or missing private-range "
     "direct rules.", "iOS 包含所有网络开着，或缺私有网段直连规则。"),
)


_TROUBLESHOOTING_PLATFORMS = (
    ("ios", "macos"),                       # enforceRoutes
    ("windows", "macos", "linux"),          # desktop TUN admin
    ("ios", "macos"),                       # APNs / Apple push
    (),                                     # apps bypass: all
    (),                                     # DNS leak: all
    ("ios", "android"),                     # Wi-Fi vs cellular
    ("windows", "macos", "linux"),          # browser WebRTC
    ("ios", "macos"),                       # include-all-networks / LAN
)


def _troubleshooting_for(plat: str | None):
    if plat is None:
        return _TROUBLESHOOTING
    return tuple(row for row, plats in
                 zip(_TROUBLESHOOTING, _TROUBLESHOOTING_PLATFORMS)
                 if not plats or plat in plats)


def render_guide(config: Any = None, core: str = "sing-box",
                 platform: str | None = None,
                 client: str | None = None,
                 lang: str = "zh", source: str = "",
                 client_version: str | None = None) -> str:
    """Beginner setup checklist accompanying a config."""
    zh = lang == "zh"
    plat = normalize_platform(platform) if platform else None
    cli = CLIENTS.get(client) if client else None
    if plat is None and cli is not None and len(cli.platforms) == 1:
        plat = cli.platforms[0]
    lines: list[str] = []
    title = "配置配套设置指南" if zh else "Companion setup guide"
    lines.append(f"# {title}")
    meta = []
    if source:
        meta.append(source)
    meta.append(f"core={core}")
    if plat:
        meta.append(f"platform={plat}")
    if cli:
        meta.append(f"client={cli.display}")
    lines.append(" · ".join(meta))
    if cli is not None and plat is not None \
            and plat not in cli.platforms:
        lines.append(
            f"⚠ {cli.display} 不支持 {plat} 平台（支持："
            f"{'/'.join(cli.platforms)}）；下面只列该平台适用的设置，"
            "请核对客户端与平台是否选错。" if zh else
            f"⚠ {cli.display} does not run on {plat} (supported: "
            f"{'/'.join(cli.platforms)}); only settings applicable to "
            "this platform are listed -- check the client/platform "
            "pairing.")
    lines.append("")
    lines.append(
        "配置文件只是一半。客户端应用和系统的开关决定它能不能正确运行、"
        "会不会泄漏。按下面清单逐项设置。" if zh else
        "The config file is only half the setup. Client-app and OS "
        "toggles decide whether it runs correctly and leak-free. "
        "Work through this checklist.")
    if cli is not None and cli.verified_up_to:
        lines.append(
            f"知识库验证至 {cli.display} {cli.verified_up_to}"
            f"（{cli.last_verified}）；更新版本请查 changelog："
            f"{cli.changelog_url}" if zh else
            f"Knowledge base verified up to {cli.display} "
            f"{cli.verified_up_to} ({cli.last_verified}); for newer "
            f"versions see changelog: {cli.changelog_url}")
        if client_version and version_newer(client_version,
                                            cli.verified_up_to):
            lines.append(
                f"⚠ 你的版本 {client_version} 比已验证版本新，"
                "开关位置/默认值可能已变。" if zh else
                f"⚠ Your version {client_version} is newer than "
                "verified; toggle locations/defaults may differ.")
    lines.append(
        "原则：能在配置文件里设的都已写进配置；下面只列配置管不了、"
        "必须在应用/系统里设的。每项写清在哪设、设什么、为什么、"
        "设错后果。" if zh else
        "Principle: everything settable in the config file is in "
        "the config. Below are only settings the config cannot "
        "control: where, what, why, consequence if wrong.")
    guidance = client_guidance(plat, client, lang)
    if guidance:
        lines.append("")
        lines.append("## " + ("应用与系统设置（逐项核对）" if zh
                              else "App & OS settings (check each)"))
        for g in guidance:
            mark = {"breaks": "⛔", "leaks": "⚠", "exposes": "⚠"}.get(
                g["danger"], "•")
            lines.append(f"- [ ] {mark} **{g['setting']}** → {g['expect']}")
            lines.append(f"      {g['why']}")
            if g["danger"]:
                lines.append(
                    "      设错后果：" + {
                        "breaks": "可能断网或功能失效",
                        "leaks": "流量/DNS 可能绕过代理泄漏",
                        "exposes": "可能把代理/控制面暴露给他人",
                    }[g["danger"]] if zh else
                    "      If wrong: " + {
                        "breaks": "networking may break",
                        "leaks": "traffic/DNS may bypass and leak",
                        "exposes": "proxy/control surface may be exposed",
                    }[g["danger"]])
    findings = audit_client(config, core, plat, client,
                            client_version) \
        if config is not None else []
    real = [f for f in findings
            if f.code != "client/settings-reminder"]
    if real:
        lines.append("")
        lines.append("## " + ("这份配置在该客户端/平台上的注意点" if zh
                              else "Config notes for this client/platform"))
        for f in real:
            d = CLIENT_CHECK_DEFS[f.code]
            lines.append(f"- [{f.severity.value}] "
                         f"{d[2] if zh else d[1]} ({f.code})")
            lines.append(f"      {d[6] if zh else d[5]}")
    lines.append("")
    lines.append("## " + ("验证（设置完必做）" if zh
                          else "Verify (always, after setup)"))
    steps_zh = [
        "1. 静态审计：`ai-proxy-doctor check --platform "
        f"{plat or '<平台>'} --client {client or '<客户端>'} 配置文件`，0 error。",
        "2. 实测：`ai-proxy-doctor live 配置文件 --egress`，确认出口 IP "
        "是节点、DNS 解析器不在本地运营商。",
        "3. 断开测试：关掉隧道确认流量行为符合预期（常开+阻断时应断网，"
        "不是悄悄直连）。",
        "4. 换网络再测一次（Wi-Fi ↔ 移动网络），IPv6 行为可能不同。",
    ]
    steps_en = [
        "1. Static audit: `ai-proxy-doctor check --platform "
        f"{plat or '<platform>'} --client {client or '<client>'} "
        "config`, 0 errors.",
        "2. Live test: `ai-proxy-doctor live config --egress`; egress IP "
        "must be the node's, DNS resolver must not be your ISP.",
        "3. Kill-switch test: stop the tunnel and confirm traffic "
        "blocks (always-on + block) instead of silently going direct.",
        "4. Re-test on the other network (Wi-Fi vs cellular); IPv6 "
        "behaviour differs.",
    ]
    lines += steps_zh if zh else steps_en
    lines.append("")
    lines.append("## " + ("症状 → 原因" if zh else "Symptom -> cause"))
    for en_s, zh_s, en_c, zh_c in _troubleshooting_for(plat):
        lines.append(f"- **{zh_s if zh else en_s}**："
                     f"{zh_c if zh else en_c}" if zh else
                     f"- **{en_s}**: {en_c}")
    lines.append("")
    lines.append(
        "证据等级：official=官方文档，community=社区实测，"
        "inferred=平台机制推断。详见 docs/CLIENT-SETTINGS.md。" if zh else
        "Evidence: official=docs, community=field reports, "
        "inferred=platform mechanics. See docs/CLIENT-SETTINGS.md.")
    return "\n".join(lines) + "\n"


def guide_main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    from pathlib import Path

    parser = argparse.ArgumentParser(
        prog="ai-proxy-doctor guide",
        description="Print the companion app/OS setup checklist for "
                    "a config on a platform/client (settings outside "
                    "the config file that decide correctness).")
    parser.add_argument("config", nargs="?", default=None,
                        help="config file (optional; guide works "
                             "without one)")
    parser.add_argument("--platform",
                        choices=[*PLATFORMS_ALL, "desktop"],
                        default=None)
    parser.add_argument("--client", choices=list(CLIENT_NAMES),
                        default=None)
    parser.add_argument("--core", default="auto",
                        choices=["auto", "sing-box", "mihomo", "xray",
                                 "hysteria2", "tuic", "wireguard",
                                 "shadowsocks", "v2ray"])
    parser.add_argument("--lang", choices=["en", "zh", "auto"],
                        default="auto")
    parser.add_argument("--client-version", default=None,
                        metavar="VER",
                        help="your client version; warns when newer "
                             "than the verified knowledge base")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write guide to FILE instead of stdout")
    args = parser.parse_args(argv)
    from .cli import _load_config, resolve_lang
    config, core = None, args.core
    if args.config:
        config, error, core = _load_config(args.config, args.core)
        if error:
            print(f"ai-proxy-doctor guide: {error}", file=sys.stderr)
            return 2
    if core == "auto":
        core = "sing-box"
    text = render_guide(config, core, args.platform, args.client,
                        resolve_lang(args.lang),
                        source=args.config or "",
                        client_version=args.client_version)
    if args.output:
        from .atomic_write import write_guide_text
        try:
            write_guide_text(args.output, text, [args.config])
        except (ValueError, OSError) as exc:
            print(f"ai-proxy-doctor guide: {exc}", file=sys.stderr)
            return 2
        print(f"ai-proxy-doctor guide: wrote {args.output}",
              file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0
