"""Shadowsocks + V2Ray engines.

Field names, enums and defaults verified 2026-12-14 against primary
sources (docs-verify step, see docs/MULTI-CORE-PLAN.md gate 1):

* shadowsocks.org config format (server / server_port / local_port /
  password / method; AEAD recommended, stream ciphers deprecated) and
  SIP022 (2022-blake3 PSK is base64, fixed length: 16 bytes for
  aes-128-gcm, 32 bytes for aes-256-gcm / chacha20-poly1305; the old
  EVP_BytesToKey password derivation must not be used).
* shadowsocks-libev man page (timeout default 60, fast_open,
  reuse_port, no_delay, nameserver, mode tcp_only|udp_only|tcp_and_udp,
  plugin / plugin_opts, acl, manager_address, port_password, user,
  interface, key, tunnel_address).
* shadowsocks-rust README/config (extended ``servers`` / ``locals``
  lists, udp_timeout, ipv6_first / ipv6_only, mptcp, nofile,
  plugin_args, disabled, remarks, dns predefined names such as
  google / cloudflare).  Fields only seen in one implementation are
  accepted by the unknown-field allowlist; checks that could not be
  verified against a primary source stay at warn/info.
* V2Ray (v2fly) vs Xray: the JSON shapes are near-identical
  (inbounds/outbounds with ``protocol``).  Only strong V2Ray markers
  auto-detect as ``v2ray`` (mtproto protocol, legacy singular
  inbound/outbound or *Detour keys, QUIC transport, VMess alterId > 0);
  anything ambiguous is treated as Xray, and ``--core v2ray`` forces
  this engine, which reuses the Xray checks plus V2Ray-specific ones
  (alterId legacy handshake + time sync, mtproto secret, QUIC
  transport, and Xray-only features such as REALITY / xtls flow /
  xhttp that V2Ray cannot run).

Each check definition is one row, same shape as others_fields.DEFS:
  code -> (severity, en_title, zh_title, en_problem, zh_problem,
           en_fix, zh_fix, example)
present.py registers titles/zh/examples from DEFS, so a code can never
exist without beginner text in both languages.  Finding text never
echoes password / key / server-address values.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .determinism import (decode_b64_tolerant, is_ascii_digits,
                          is_link_local_ip,
                          is_loopback_ip, is_private_ip,
                          is_unspecified_ip)

from .checks import Finding, Severity, _clean, _dicts, _enrich, _scalar_str


def _d(rows):
    return {r[0]: r[1:] for r in rows}


DEFS: dict[str, tuple] = {}
DEFS.update(_d([
 ("shadowsocks/unknown-field","warn","Unknown field (possible typo)","不认识的字段（可能拼写错误）","This key is not a documented Shadowsocks field (libev or rust), so it is silently ignored — a typo here means the setting you wanted never applies.","这个键不是 Shadowsocks 文档里的字段（libev 或 rust 都没有），会被静默忽略——拼写错误意味着你想要的设置根本没生效。","Check the spelling (server_port, local_address, plugin_opts use underscores), or delete the key.","核对拼写（server_port、local_address、plugin_opts 用下划线），或者删掉这个键。",'\"server_port\": 8388'),
 ("shadowsocks/server-missing","error","No server address","没有服务器地址","There is no server (and no servers list): Shadowsocks does not know where to connect, or what to bind on the server side.","没有 server（也没有 servers 列表）：Shadowsocks 不知道要连到哪里，服务端也不知道绑哪个地址。","Add \"server\": your server hostname/IP (client) or bind address such as \"::\" (server).","加上 \"server\"：客户端写服务器域名/IP，服务端写绑定地址比如 \"::\"。",'\"server\": \"example.com\"'),
 ("shadowsocks/server-type","error","server has the wrong type","server 类型写错了","server must be a hostname/IP string (or a list of bind addresses on a server), not a number, object or boolean.","server 必须是域名/IP 字符串（服务端也可以是绑定地址列表），不能是数字、对象或布尔值。","Write server as a quoted string.","把 server 写成带引号的字符串。",'\"server\": \"example.com\"'),
 ("shadowsocks/server-invalid","error","server address is invalid","server 地址无效","The server value is empty or contains spaces or a URL scheme, so it cannot be resolved or bound.","server 的值是空的，或者带空格/网址前缀，没法解析或绑定。","Write just the hostname or IP, with no https:// prefix and no spaces.","只写域名或 IP，不要加 https:// 前缀，不要带空格。",'\"server\": \"example.com\"'),
 ("shadowsocks/server-contains-port","warn","Port written inside server","端口写进了 server 里","server already contains a port, but Shadowsocks expects the port separately in server_port; the combined value usually fails to resolve.","server 里已经带了端口，但 Shadowsocks 要求端口单独写在 server_port 里，合在一起通常解析不了。","Move the port to server_port and leave only the host in server.","把端口移到 server_port，server 里只留主机名。",'\"server\": \"example.com\", \"server_port\": 8388'),
 ("shadowsocks/server-port-missing","error","No server_port","没有 server_port","server_port is missing, so Shadowsocks does not know which port the server listens on (8388 is only a convention, not a safe default to rely on).","缺少 server_port，Shadowsocks 不知道服务器监听哪个端口（8388 只是惯例，不能靠默认）。","Add \"server_port\" with the port your server actually listens on.","加上 \"server_port\"，写服务器实际监听的端口。",'\"server_port\": 8388'),
 ("shadowsocks/server-port-type","error","server_port is not a number","server_port 不是数字","server_port must be a whole number without quotes; a quoted string is rejected or ignored by most implementations.","server_port 必须是没加引号的整数；带引号的字符串多数实现会拒绝或忽略。","Remove the quotes around the port number.","去掉端口数字外面的引号。",'\"server_port\": 8388'),
 ("shadowsocks/server-port-out-of-range","error","server_port is out of range","server_port 超出范围","Ports must be between 1 and 65535; this value can never be listened on or connected to.","端口必须在 1 到 65535 之间；这个值永远监听不了也连不上。","Use a port between 1 and 65535.","改用 1 到 65535 之间的端口。",'\"server_port\": 8388'),
 ("shadowsocks/server-port-privileged","info","server_port needs root/admin","server_port 需要管理员权限","Ports below 1024 usually need root/admin to listen on; a normal user process will fail to start.","1024 以下的端口通常需要 root/管理员才能监听，普通用户进程会启动失败。","Use a port above 1024, or grant the process the needed capability.","改用 1024 以上的端口，或者给进程相应的权限。",'\"server_port\": 8388'),
 ("shadowsocks/password-missing","error","No password","没有密码","There is no password (and no key): Shadowsocks authentication is the password, so the server cannot start or the client cannot connect.","没有 password（也没有 key）：Shadowsocks 靠密码认证，没有它服务端起不来、客户端也连不上。","Add the same long random password on server and client (for 2022-blake3, a base64 key).","服务端和客户端加上同一串够长的随机密码（2022-blake3 用 base64 密钥）。",'\"password\": \"a-long-random-password\"'),
 ("shadowsocks/password-type","error","password is not text","password 不是字符串","password must be a quoted string; numbers or objects are rejected.","password 必须是带引号的字符串，数字或对象会被拒绝。","Quote the password as a string.","把密码写成带引号的字符串。",'\"password\": \"a-long-random-password\"'),
 ("shadowsocks/password-empty","error","Password is empty","密码是空的","An empty password means anyone who finds the port can use your server as an open proxy.","密码为空，任何人找到这个端口都能把你的服务器当开放代理用。","Set a long random password, identical on both sides.","设置一串够长的随机密码，两边保持一致。",'\"password\": \"a-long-random-password\"'),
 ("shadowsocks/password-weak","warn","Password is weak","密码太弱","This password is short or a common guess. Shadowsocks has no rate limiting or second factor: the password is the whole lock.","这个密码太短或是常见猜测。Shadowsocks 没有限速也没有二次验证，密码就是整把锁。","Use at least 16 random characters, or switch to a 2022-blake3 method with a generated key.","用至少 16 位随机字符，或者换成 2022-blake3 方法并生成密钥。",'\"password\": \"a-long-random-password-42\"'),
 ("shadowsocks/password-whitespace","warn","Password has leading/trailing spaces","密码首尾有空格","The password starts or ends with a space, which is usually a copy-paste accident and makes client and server disagree.","密码开头或结尾有空格，通常是复制粘贴时带进来的，会让客户端和服务端对不上。","Remove the stray spaces, or make sure both sides have exactly the same value.","去掉多余的空格，或者确保两边的值完全一致。",'\"password\": \"a-long-random-password\"'),
 ("shadowsocks/key-invalid","error","key is not a valid base64 key","key 不是有效的 base64 密钥","The key field must be base64 of exactly the method's key length; anything else is rejected at startup.","key 字段必须是 base64，且长度正好等于该 method 的密钥长度，否则启动时会被拒绝。","Generate one with openssl rand -base64 32 (16 for aes-128), or use password instead.","用 openssl rand -base64 32 生成（aes-128 用 16），或者改用 password。",'\"key\": \"base64-key-here\"'),
 ("shadowsocks/key-and-password","info","Both key and password are set","key 和 password 都写了","Both key and password are present; implementations pick one (usually key), so editing the other has no effect and confuses debugging.","key 和 password 同时存在，实现只会用其中一个（通常是 key），改另一个没效果，排查问题时容易糊涂。","Keep only the one you actually use.","只保留你真正用的那一个。",'\"password\": \"a-long-random-password\"'),
 ("shadowsocks/method-missing","warn","No method (dangerous default)","没写 method（危险的默认值）","method is omitted. Older implementations default to a deprecated stream cipher such as aes-256-cfb, which has no integrity protection.","没写 method。旧实现默认用已过时的流密码（比如 aes-256-cfb），没有完整性保护。","Write method explicitly; chacha20-ietf-poly1305 or a 2022-blake3 method is recommended.","明确写出 method；推荐 chacha20-ietf-poly1305 或 2022-blake3 系列。",'\"method\": \"chacha20-ietf-poly1305\"'),
 ("shadowsocks/method-type","error","method is not text","method 不是字符串","method must be a quoted string naming the cipher.","method 必须是带引号的字符串，写加密方法的名字。","Quote the method name.","把 method 的名字加上引号。",'\"method\": \"chacha20-ietf-poly1305\"'),
 ("shadowsocks/method-unknown","error","Unknown encryption method","不认识的加密方法","This method name is not a Shadowsocks cipher any common implementation knows, so the config will be rejected.","这个 method 名字不是常见实现认识的 Shadowsocks 加密方法，配置会被拒绝。","Use chacha20-ietf-poly1305, aes-256-gcm, or a 2022-blake3 method, spelled exactly.","改用 chacha20-ietf-poly1305、aes-256-gcm 或 2022-blake3 系列，拼写要完全一致。",'\"method\": \"chacha20-ietf-poly1305\"'),
 ("shadowsocks/method-case","warn","Method capitalisation may not match","method 大小写可能对不上","Cipher names are lower-case; a capitalised method is rejected by case-sensitive implementations.","加密方法名是小写的；带大写字母的 method 会被大小写敏感的实现拒绝。","Write the method in lower case.","把 method 全部写成小写。",'\"method\": \"aes-256-gcm\"'),
 ("shadowsocks/method-none","error","No encryption (method none/plain)","没有加密（method 是 none/plain）","method none/plain sends traffic unencrypted: anyone on the path can read and modify it. It is only for debugging on a trusted network.","method none/plain 会明文传输，路径上任何人都能看、能改。它只适合在可信网络里调试。","Switch both sides to chacha20-ietf-poly1305 or a 2022-blake3 method.","两边都换成 chacha20-ietf-poly1305 或 2022-blake3 系列。",'\"method\": \"chacha20-ietf-poly1305\"'),
 ("shadowsocks/method-broken-cipher","error","Broken cipher (rc4/blowfish/des)","已被攻破的加密（rc4/blowfish/des）","rc4, blowfish and des family ciphers are broken or far too weak, and have no integrity protection; traffic can be decrypted or tampered with.","rc4、blowfish、des 系列加密已被攻破或太弱，也没有完整性保护，流量可能被解密或篡改。","Switch both sides to chacha20-ietf-poly1305 or a 2022-blake3 method.","两边都换成 chacha20-ietf-poly1305 或 2022-blake3 系列。",'\"method\": \"chacha20-ietf-poly1305\"'),
 ("shadowsocks/method-stream-cipher","warn","Deprecated stream cipher","已过时的流密码","Stream ciphers (aes-cfb/ctr/ofb, camellia-cfb, chacha20, salsa20) are deprecated: no integrity or authenticity, and they are actively probed. shadowsocks.org recommends AEAD instead.","流密码（aes-cfb/ctr/ofb、camellia-cfb、chacha20、salsa20）已过时：没有完整性保护，还容易被主动探测。shadowsocks.org 推荐改用 AEAD。","Switch server and client together to chacha20-ietf-poly1305 or a 2022-blake3 method.","服务端和客户端一起换成 chacha20-ietf-poly1305 或 2022-blake3 系列。",'\"method\": \"chacha20-ietf-poly1305\"'),
 ("shadowsocks/ss2022-password-not-base64","error","2022-blake3 password is not base64","2022-blake3 的密码不是 base64","2022-blake3 methods take a base64 pre-shared key, not a normal password (SIP022 forbids deriving a key from a password).","2022-blake3 方法用的是 base64 预共享密钥，不是普通密码（SIP022 禁止从密码派生密钥）。","Generate a key: openssl rand -base64 16 (aes-128) or 32 (aes-256/chacha20), same on both sides.","生成密钥：openssl rand -base64 16（aes-128）或 32（aes-256/chacha20），两边用同一个。",'\"method\": \"2022-blake3-aes-256-gcm\"'),
 ("shadowsocks/ss2022-password-length","error","2022-blake3 key has the wrong length","2022-blake3 密钥长度不对","The base64 key must decode to exactly 16 bytes (aes-128) or 32 bytes (aes-256/chacha20); a plain password or a key for the other method will not work.","base64 密钥解码后必须正好是 16 字节（aes-128）或 32 字节（aes-256/chacha20）；普通密码或另一种方法的密钥都不行。","Generate a fresh key of the right size: openssl rand -base64 16 or 32.","重新生成正确长度的密钥：openssl rand -base64 16 或 32。",'\"method\": \"2022-blake3-aes-128-gcm\"'),
 ("shadowsocks/ss2022-password-weak-key","warn","2022-blake3 key looks non-random","2022-blake3 密钥看起来不是随机的","This key is all zeros, one repeated byte, or a simple sequence — the kind of placeholder that ends up shared by everyone who copies the example.","这个密钥全是零、同一个字节重复、或简单数列——这种占位符会被所有抄示例的人共用。","Generate a real random key with openssl rand -base64 and keep it private.","用 openssl rand -base64 生成真正的随机密钥，并保密。",'\"password\": \"generated-base64-key\"'),
 ("shadowsocks/local-address-type","error","local_address is not text","local_address 不是字符串","local_address must be a quoted IP address string.","local_address 必须是带引号的 IP 地址字符串。","Quote the address, e.g. \"127.0.0.1\".","把地址加上引号，比如 \"127.0.0.1\"。",'\"local_address\": \"127.0.0.1\"'),
 ("shadowsocks/local-address-invalid","error","local_address is not a valid address","local_address 不是有效地址","local_address is not an IP address (or contains a port/scheme), so the local listener cannot bind to it.","local_address 不是 IP 地址（或带了端口/前缀），本地监听绑不上。","Use a plain IP such as 127.0.0.1; put the port in local_port.","用纯 IP，比如 127.0.0.1；端口写到 local_port。",'\"local_address\": \"127.0.0.1\"'),
 ("shadowsocks/local-address-public","error","Local SOCKS port is open to the network","本地 SOCKS 端口对网络开放","The local listener binds beyond this device and Shadowsocks local has no authentication: anyone who can reach it can use your connection as an open proxy.","本地监听绑到了本机之外，而 Shadowsocks 本地端没有认证：任何能连到它的人都能把你的连接当开放代理用。","Bind local_address to 127.0.0.1 unless you deliberately share it on a trusted LAN.","把 local_address 绑到 127.0.0.1，除非你故意在可信局域网里共享。",'\"local_address\": \"127.0.0.1\"'),
 ("shadowsocks/local-port-type","error","local_port is not a number","local_port 不是数字","local_port must be a whole number without quotes.","local_port 必须是没加引号的整数。","Remove the quotes around the port number.","去掉端口数字外面的引号。",'\"local_port\": 1080'),
 ("shadowsocks/local-port-out-of-range","error","local_port is out of range","local_port 超出范围","Ports must be between 1 and 65535.","端口必须在 1 到 65535 之间。","Use a port between 1 and 65535 (1080 is conventional).","改用 1 到 65535 之间的端口（1080 是惯例）。",'\"local_port\": 1080'),
 ("shadowsocks/local-port-privileged","info","local_port needs root/admin","local_port 需要管理员权限","Ports below 1024 usually need root/admin to listen on.","1024 以下的端口通常需要 root/管理员才能监听。","Use a port above 1024 such as 1080.","改用 1024 以上的端口，比如 1080。",'\"local_port\": 1080'),
 ("shadowsocks/local-address-without-port","info","local_address without local_port","有 local_address 没 local_port","local_address is set but local_port is not, so the local listener port is whatever the implementation defaults to — apps may look in the wrong place.","写了 local_address 但没写 local_port，本地监听端口就看实现默认值，应用可能连错地方。","Write local_port explicitly (1080 is conventional).","明确写出 local_port（1080 是惯例）。",'\"local_port\": 1080'),
 ("shadowsocks/local-server-port-collision","warn","Local and server ports collide","本地端口和服务器端口撞了","The server is on this same machine and local_port equals server_port, so the client listener and the server fight over one port (or loop into each other).","服务器就在本机，local_port 和 server_port 一样，客户端监听和服务端会抢同一个端口（或互相循环）。","Give the local listener a different port, e.g. 1080.","给本地监听换一个端口，比如 1080。",'\"local_port\": 1080'),
 ("shadowsocks/timeout-type","error","timeout is not a number","timeout 不是数字","timeout is in seconds and must be a number without quotes or units.","timeout 单位是秒，必须是没加引号、没带单位的数字。","Write timeout as a plain number of seconds.","把 timeout 写成纯秒数。",'\"timeout\": 300'),
 ("shadowsocks/timeout-out-of-range","error","timeout is out of range","timeout 超出范围","A timeout of zero, negative, or over a day breaks connections immediately or never cleans them up.","timeout 为零、负数或超过一天，要么立刻断连接，要么永远不清理。","Use a value like 60 (libev default) to 300 (rust default).","用 60（libev 默认）到 300（rust 默认）之间的值。",'\"timeout\": 300'),
 ("shadowsocks/timeout-too-small","warn","timeout is very small","timeout 太小","A timeout under 10 seconds kills slow or idle connections that would otherwise work.","timeout 小于 10 秒会掐掉本来能用的慢连接和空闲连接。","Use at least 60 seconds unless you know why not.","至少用 60 秒，除非你清楚为什么要更小。",'\"timeout\": 60'),
 ("shadowsocks/timeout-huge","warn","timeout is huge","timeout 太大","A timeout over an hour keeps dead connections and file descriptors around for a very long time.","timeout 超过一小时，死连接和文件描述符会占很久不释放。","Use 60-300 seconds for normal use.","正常使用写 60-300 秒。",'\"timeout\": 300'),
 ("shadowsocks/udp-timeout-invalid","error","udp_timeout is invalid","udp_timeout 无效","udp_timeout (UDP association lifetime, seconds) must be a positive number.","udp_timeout（UDP 会话存活时间，秒）必须是正数。","Write udp_timeout as a plain number of seconds, e.g. 300.","把 udp_timeout 写成纯秒数，比如 300。",'\"udp_timeout\": 300'),
 ("shadowsocks/udp-timeout-huge","warn","udp_timeout is huge","udp_timeout 太大","A UDP association lifetime over an hour keeps NAT mappings and sockets alive far longer than needed.","UDP 会话存活超过一小时，NAT 映射和套接字会占得比需要的久得多。","Use 300 seconds (the rust default) or less.","用 300 秒（rust 默认）或更小。",'\"udp_timeout\": 300'),
 ("shadowsocks/mode-unknown","error","Unknown mode","不认识的 mode","mode must be tcp_only, udp_only or tcp_and_udp; anything else is rejected or silently treated as TCP only.","mode 只能是 tcp_only、udp_only 或 tcp_and_udp；其他值会被拒绝，或被静默当成只走 TCP。","Set mode to tcp_and_udp if you need UDP (games, DNS, QUIC).","需要 UDP（游戏、DNS、QUIC）就把 mode 写成 tcp_and_udp。",'\"mode\": \"tcp_and_udp\"'),
 ("shadowsocks/mode-udp-only","info","UDP only: TCP apps will not work","只走 UDP：TCP 应用用不了","mode udp_only relays UDP only; browsers and most apps need TCP and will fail through this config.","mode udp_only 只转发 UDP；浏览器和大多数应用需要 TCP，走这份配置会失败。","Use tcp_and_udp unless this config is deliberately UDP-only.","除非故意只走 UDP，否则用 tcp_and_udp。",'\"mode\": \"tcp_and_udp\"'),
 ("shadowsocks/fast-open-type","error","fast_open is not true/false","fast_open 不是 true/false","fast_open must be a JSON boolean (true/false without quotes).","fast_open 必须是 JSON 布尔值（true/false，不加引号）。","Write \"fast_open\": true or false, without quotes.","写成 \"fast_open\": true 或 false，不要加引号。",'\"fast_open\": true'),
 ("shadowsocks/fast-open-udp-only","warn","fast_open with UDP-only mode does nothing","fast_open 配 udp_only 没作用","TCP Fast Open only affects TCP, but mode is udp_only, so this setting never applies (and TFO also needs OS support on both ends).","TCP Fast Open 只影响 TCP，但 mode 是 udp_only，这个设置永远用不上（TFO 还需要两端系统都支持）。","Remove fast_open, or change mode to tcp_and_udp.","删掉 fast_open，或者把 mode 改成 tcp_and_udp。",'\"mode\": \"tcp_and_udp\"'),
 ("shadowsocks/reuse-port-type","error","reuse_port is not true/false","reuse_port 不是 true/false","reuse_port must be a JSON boolean (true/false without quotes).","reuse_port 必须是 JSON 布尔值（true/false，不加引号）。","Write \"reuse_port\": true or false, without quotes.","写成 \"reuse_port\": true 或 false，不要加引号。",'\"reuse_port\": true'),
 ("shadowsocks/no-delay-type","error","no_delay is not true/false","no_delay 不是 true/false","no_delay (TCP_NODELAY) must be a JSON boolean (true/false without quotes).","no_delay（TCP_NODELAY）必须是 JSON 布尔值（true/false，不加引号）。","Write \"no_delay\": true or false, without quotes.","写成 \"no_delay\": true 或 false，不要加引号。",'\"no_delay\": true'),
 ("shadowsocks/mptcp-type","error","mptcp is not true/false","mptcp 不是 true/false","mptcp must be a JSON boolean (true/false without quotes), and needs kernel support.","mptcp 必须是 JSON 布尔值（true/false，不加引号），还需要内核支持。","Write \"mptcp\": true or false, without quotes.","写成 \"mptcp\": true 或 false，不要加引号。",'\"mptcp\": false'),
 ("shadowsocks/ipv6-first-type","error","ipv6_first is not true/false","ipv6_first 不是 true/false","ipv6_first must be a JSON boolean (true/false without quotes).","ipv6_first 必须是 JSON 布尔值（true/false，不加引号）。","Write \"ipv6_first\": true or false, without quotes.","写成 \"ipv6_first\": true 或 false，不要加引号。",'\"ipv6_first\": true'),
 ("shadowsocks/ipv6-only-type","error","ipv6_only is not true/false","ipv6_only 不是 true/false","ipv6_only must be a JSON boolean (true/false without quotes).","ipv6_only 必须是 JSON 布尔值（true/false，不加引号）。","Write \"ipv6_only\": true or false, without quotes.","写成 \"ipv6_only\": true 或 false，不要加引号。",'\"ipv6_only\": false'),
 ("shadowsocks/ipv6-flags-redundant","info","ipv6_first is redundant with ipv6_only","ipv6_only 时 ipv6_first 多余","ipv6_only already forces IPv6, so ipv6_first changes nothing; keeping both invites confusion about which one is in effect.","ipv6_only 已经强制 IPv6，ipv6_first 不改变任何事；两个都留着容易搞不清哪个生效。","Keep ipv6_only and delete ipv6_first.","保留 ipv6_only，删掉 ipv6_first。",'\"ipv6_only\": true'),
 ("shadowsocks/nameserver-type","error","nameserver/dns has the wrong type","nameserver/dns 类型写错了","nameserver (libev) / dns (rust) must be a string (or list of strings) naming DNS servers.","nameserver（libev）/ dns（rust）必须是字符串（或字符串列表），写 DNS 服务器。","Write it as a quoted IP/host string.","写成带引号的 IP/主机名字符串。",'\"nameserver\": \"1.1.1.1\"'),
 ("shadowsocks/nameserver-invalid","error","nameserver/dns value is invalid","nameserver/dns 的值无效","This nameserver value is empty, contains spaces, or has a bad port, so name resolution will fail or fall back unexpectedly.","这个 nameserver 值是空的、带空格或端口写错，域名解析会失败或意外回退。","Use a plain DNS IP (optionally host:port), or a rust predefined name like cloudflare.","用纯 DNS IP（可带 host:port），或 rust 预定义名字比如 cloudflare。",'\"nameserver\": \"1.1.1.1\"'),
 ("shadowsocks/nameserver-plaintext","warn","Plaintext DNS server","明文 DNS 服务器","This DNS server is queried in plaintext: on the server side that reveals every target domain to the server's network and lets it be hijacked; on the client side it can leak lookups outside the tunnel.","这个 DNS 服务器是明文查询的：服务端会把每个目标域名暴露给服务器所在网络，还能被劫持；客户端则可能让查询泄漏到隧道外。","Prefer an encrypted resolver where your implementation supports it, or a trusted local resolver.","实现支持的话优先用加密解析器，或者可信的本地解析器。",'\"dns\": \"cloudflare_tls\"'),
 ("shadowsocks/plugin-type","error","plugin is not text","plugin 不是字符串","plugin (SIP003) must be a quoted string naming the plugin program.","plugin（SIP003）必须是带引号的字符串，写插件程序的名字。","Quote the plugin name, e.g. \"v2ray-plugin\".","把插件名加上引号，比如 \"v2ray-plugin\"。",'\"plugin\": \"v2ray-plugin\"'),
 ("shadowsocks/plugin-empty","warn","plugin is empty","plugin 是空的","An empty plugin string is ignored by some implementations and an error in others; either way no plugin runs.","空的 plugin 字符串有些实现忽略、有些报错；不管怎样都不会有插件在跑。","Name the plugin, or delete the plugin key.","写上插件名，或者删掉 plugin 这一项。",'\"plugin\": \"obfs-local\"'),
 ("shadowsocks/plugin-opts-without-plugin","warn","plugin_opts without plugin","有 plugin_opts 没 plugin","plugin_opts only mean something when a plugin is set; without plugin they are silently ignored and the camouflage you expect never happens.","plugin_opts 只有配了 plugin 才有意义；没有 plugin 会被静默忽略，你以为的形态借用根本没生效。","Add the plugin name, or delete plugin_opts.","补上 plugin 名字，或者删掉 plugin_opts。",'\"plugin\": \"obfs-local\"'),
 ("shadowsocks/plugin-opts-type","error","plugin_opts is not text","plugin_opts 不是字符串","plugin_opts must be one semicolon-separated string, not an object or list.","plugin_opts 必须是一个分号分隔的字符串，不能是对象或列表。","Write it as \"obfs=http;obfs-host=example.com\" style text.","写成 \"obfs=http;obfs-host=example.com\" 这样的字符串。",'\"plugin_opts\": \"obfs=http;obfs-host=example.com\"'),
 ("shadowsocks/plugin-opts-malformed","warn","plugin_opts looks malformed","plugin_opts 看起来写坏了","plugin_opts has an empty segment, a leading/trailing semicolon, or a newline; SIP003 options are semicolon-separated key=value pairs and stray separators break parsing.","plugin_opts 里有空段、开头/结尾的分号或换行；SIP003 选项是分号分隔的 key=value，多余分隔符会让解析出错。","Write options as key=value;key=value with no empty segments.","选项写成 key=value;key=value，不要有空段。",'\"plugin_opts\": \"obfs=tls;obfs-host=example.com\"'),
 ("shadowsocks/plugin-unknown","info","Unrecognised plugin name","不认识的插件名","This plugin name is not one of the common SIP003 plugins (obfs-local, v2ray-plugin, xray-plugin, kcptun, cloak...). It may be a custom binary — make sure it is installed and in PATH on both sides.","这个插件名不是常见的 SIP003 插件（obfs-local、v2ray-plugin、xray-plugin、kcptun、cloak 等）。它可能是自定义程序——确认两边都装了且在 PATH 里。","Check the spelling, or install the plugin on both sides.","核对拼写，或者在两边都装上这个插件。",'\"plugin\": \"v2ray-plugin\"'),
 ("shadowsocks/plugin-obfs-mode-missing","warn","obfs plugin without obfs mode","obfs 插件没写 obfs 模式","obfs-local/simple-obfs needs obfs=http or obfs=tls in plugin_opts (and the matching obfs-server mode on the server); without it the plugin usually refuses to start.","obfs-local/simple-obfs 需要在 plugin_opts 里写 obfs=http 或 obfs=tls（服务端配对应的 obfs-server 模式）；不写插件通常拒绝启动。","Add obfs=http or obfs=tls (plus obfs-host) to plugin_opts.","在 plugin_opts 里加上 obfs=http 或 obfs=tls（以及 obfs-host）。",'\"plugin_opts\": \"obfs=http;obfs-host=example.com\"'),
 ("shadowsocks/plugin-tls-no-host","warn","Plugin TLS without a host name","插件开 TLS 但没写域名","The plugin enables TLS but plugin_opts has no host=, so the certificate name defaults to something the server certificate probably does not cover.","插件开了 TLS，但 plugin_opts 里没有 host=，证书域名会默认成服务器证书多半不覆盖的名字。","Add host=your-domain to plugin_opts, matching the server certificate.","在 plugin_opts 里加上 host=你的域名，和服务器证书一致。",'\"plugin_opts\": \"tls;host=example.com\"'),
 ("shadowsocks/plugin-args-type","error","plugin_args is not a list of strings","plugin_args 不是字符串列表","plugin_args (rust) must be a list of argument strings.","plugin_args（rust）必须是参数字符串的列表。","Write plugin_args as a JSON list of strings.","把 plugin_args 写成 JSON 字符串列表。",'\"plugin_args\": [\"-v\"]'),
 ("shadowsocks/plugin-mode-unknown","error","Unknown plugin_mode","不认识的 plugin_mode","plugin_mode must be exactly tcp_only, udp_only or tcp_and_udp (lower case); shadowsocks-rust rejects anything else at startup, including tcp/udp spellings and capitalisation.","plugin_mode 只能是 tcp_only、udp_only 或 tcp_and_udp（全小写）；其他值 shadowsocks-rust 启动时直接拒绝，包括 tcp/udp 写法和大写。","Set plugin_mode to tcp_and_udp, or delete it for the default tcp_only.","把 plugin_mode 改成 tcp_and_udp，或者删掉它用默认的 tcp_only。",'"plugin_mode": "tcp_and_udp"'),
 ("shadowsocks/acl-type","error","acl is not a path string","acl 不是路径字符串","acl must be a quoted path to an ACL file.","acl 必须是带引号的 ACL 文件路径。","Quote the ACL file path.","把 ACL 文件路径加上引号。",'\"acl\": \"/etc/shadowsocks/acl.txt\"'),
 ("shadowsocks/acl-empty","warn","acl path is empty","acl 路径是空的","An empty acl path is ignored or fails to open; either way the access rules you expect are not applied.","空的 acl 路径会被忽略或打开失败；不管怎样你以为的访问规则都没生效。","Point acl at a real file, or delete the key.","让 acl 指向真实文件，或者删掉这一项。",'\"acl\": \"/etc/shadowsocks/acl.txt\"'),
 ("shadowsocks/manager-address-invalid","error","manager_address is invalid","manager_address 无效","manager_address must be a unix socket path or host[:port]; this value cannot be bound.","manager_address 必须是 unix 套接字路径或 host[:port]；这个值绑不上。","Use a unix socket path, or 127.0.0.1 with manager_port.","用 unix 套接字路径，或者 127.0.0.1 配 manager_port。",'\"manager_address\": \"127.0.0.1\"'),
 ("shadowsocks/manager-address-public","error","Manager API is exposed to the network","Manager API 暴露在网络上","The manager API has no authentication and can add/remove servers and read traffic stats; binding it beyond this device hands that control to the network.","Manager API 没有认证，能增删服务器、读流量统计；绑到本机之外等于把控制权交给网络上的人。","Bind manager_address to 127.0.0.1 or a unix socket only.","把 manager_address 只绑到 127.0.0.1 或 unix 套接字。",'\"manager_address\": \"127.0.0.1\"'),
 ("shadowsocks/manager-port-invalid","error","manager_port is invalid","manager_port 无效","manager_port must be a whole number between 1 and 65535.","manager_port 必须是 1 到 65535 之间的整数。","Fix manager_port to a valid port number.","把 manager_port 改成有效的端口号。",'\"manager_port\": 6100'),
 ("shadowsocks/manager-port-without-address","warn","manager_port without manager_address","有 manager_port 没 manager_address","manager_port alone does not enable the manager API; without manager_address nothing listens there.","只有 manager_port 不会启用 Manager API；没有 manager_address 就没有东西在那里监听。","Add manager_address (127.0.0.1 or a unix socket), or delete manager_port.","补上 manager_address（127.0.0.1 或 unix 套接字），或者删掉 manager_port。",'\"manager_address\": \"127.0.0.1\", \"manager_port\": 6100'),
 ("shadowsocks/port-password-type","error","port_password is not an object","port_password 不是对象","port_password (libev multi-user) must be an object mapping port strings to passwords.","port_password（libev 多用户）必须是对象，把端口字符串映射到密码。","Write port_password as {\"8388\": \"password\"} style object.","把 port_password 写成 {\"8388\": \"password\"} 这样的对象。",'\"port_password\": {\"8388\": \"a-long-random-password\"}'),
 ("shadowsocks/port-password-empty","error","port_password is empty","port_password 是空的","port_password has no entries, so the multi-user server has no user who can connect.","port_password 里没有任何条目，多用户服务器没有用户能连。","Add at least one \"port\": \"password\" entry.","至少加一条 \"端口\": \"密码\"。",'\"port_password\": {\"8388\": \"a-long-random-password\"}'),
 ("shadowsocks/port-password-port-invalid","error","port_password has a bad port or password","port_password 里有坏端口或坏密码","Every port_password key must be a port 1-65535 and every value a non-empty password string.","port_password 的每个键必须是 1-65535 的端口，每个值必须是非空密码字符串。","Fix the port keys and give every user a real password.","改好端口键，给每个用户一个真正的密码。",'\"port_password\": {\"8388\": \"a-long-random-password\"}'),
 ("shadowsocks/port-password-weak","warn","A port_password password is weak","port_password 里有弱密码","One of the multi-user passwords is short or a common guess; that user's port is only as strong as this password.","多用户密码里有一个太短或是常见猜测；那个用户的端口强度就只有这个密码的水平。","Give every user a long random password (16+ characters).","给每个用户一串够长的随机密码（16 位以上）。",'\"port_password\": {\"8388\": \"a-long-random-password-42\"}'),
 ("shadowsocks/servers-type","error","servers is not a list","servers 不是列表","The extended servers field (rust) must be a list of server objects.","扩展字段 servers（rust）必须是服务器对象的列表。","Write servers as a JSON list of {server, server_port, password, method} objects.","把 servers 写成 {server, server_port, password, method} 对象的 JSON 列表。",'\"servers\": [{ \"server\": \"example.com\" }]'),
 ("shadowsocks/servers-empty","error","servers list is empty","servers 列表是空的","servers is present but empty, so there is no server to connect to or to run.","写了 servers 但它是空的，没有服务器可连、也没服务器可跑。","Add at least one server object, or use the single-server fields.","至少加一个服务器对象，或者改用单服务器字段。",'\"servers\": [{ \"server\": \"example.com\" }]'),
 ("shadowsocks/servers-entry-type","error","A servers entry is not an object","servers 里有一项不是对象","Every servers entry must be an object with server/server_port/password/method.","servers 的每一项都必须是带 server/server_port/password/method 的对象。","Fix the entry to an object with those fields.","把这一项改成带这些字段的对象。",'\"servers\": [{ \"server\": \"example.com\" }]'),
 ("shadowsocks/servers-duplicate","warn","Duplicate server entry","服务器条目重复","Two servers entries point at the same host, port and method; load balancing gains nothing and one password edit will silently diverge.","两个 servers 条目指向同一主机、端口和方法；负载均衡没收益，改一处密码另一处会悄悄不一致。","Delete the duplicate entry.","删掉重复的那一条。",'\"servers\": [{ \"server\": \"example.com\" }]'),
 ("shadowsocks/servers-all-disabled","error","All servers are disabled","所有服务器都被禁用了","Every servers entry has disabled: true, so nothing can connect (or nothing runs, on the server side).","每个 servers 条目都是 disabled: true，什么都连不上（服务端则是什么都不跑）。","Enable at least one server entry.","至少启用一个服务器条目。",'\"disabled\": false'),
 ("shadowsocks/locals-type","error","locals is not a list","locals 不是列表","The extended locals field (rust) must be a list of local listener objects.","扩展字段 locals（rust）必须是本地监听对象的列表。","Write locals as a JSON list of {local_address, local_port, protocol} objects.","把 locals 写成 {local_address, local_port, protocol} 对象的 JSON 列表。",'\"locals\": [{ \"local_port\": 1080 }]'),
 ("shadowsocks/locals-empty","warn","locals list is empty","locals 列表是空的","locals is present but empty, so no local SOCKS/HTTP listener is started and apps have nowhere to connect.","写了 locals 但它是空的，不会启动本地 SOCKS/HTTP 监听，应用没地方连。","Add a local listener, or use local_address/local_port.","加一个本地监听，或者改用 local_address/local_port。",'\"locals\": [{ \"local_port\": 1080 }]'),
 ("shadowsocks/locals-entry-type","error","A locals entry is not an object","locals 里有一项不是对象","Every locals entry must be an object with local_address/local_port.","locals 的每一项都必须是带 local_address/local_port 的对象。","Fix the entry to an object with those fields.","把这一项改成带这些字段的对象。",'\"locals\": [{ \"local_port\": 1080 }]'),
 ("shadowsocks/local-protocol-unknown","error","Unknown local protocol","不认识的本地协议","locals protocol must be exactly socks, http, tunnel, redir, dns or tun (lower case, shadowsocks-rust); anything else, including socks5 and capitalisation, is rejected at startup.","locals 的 protocol 只能是 socks、http、tunnel、redir、dns 或 tun（全小写，shadowsocks-rust）；其他值启动时被拒绝，包括 socks5 写法和大写。","Set protocol to socks (the usual local listener).","把 protocol 改成 socks（最常用的本地监听）。",'"protocol": "socks"'),
 ("shadowsocks/local-listen-duplicate","error","Two local listeners share one address:port","两个本地监听共用一个地址:端口","Two local listeners bind the same address and port; the second one fails to start (or steals the first one's traffic).","两个本地监听绑同一个地址和端口；第二个会启动失败（或抢走第一个的流量）。","Give each local listener its own port.","给每个本地监听一个自己的端口。",'\"local_port\": 1081'),
 ("shadowsocks/user-type","error","user is not text","user 不是字符串","user (run-as account, libev) must be a quoted account name.","user（运行账号，libev）必须是带引号的账号名。","Quote the account name, e.g. \"nobody\".","把账号名加上引号，比如 \"nobody\"。",'\"user\": \"nobody\"'),
 ("shadowsocks/user-root","warn","Running as root","以 root 运行","user is root: a network-facing proxy running as root turns any bug into full machine compromise.","user 是 root：面向网络的代理以 root 运行，任何漏洞都会变成整机沦陷。","Run as an unprivileged user such as nobody after binding.","绑好端口后用 nobody 这样的低权限用户运行。",'\"user\": \"nobody\"'),
 ("shadowsocks/interface-type","error","interface is not text","interface 不是字符串","interface (outbound network interface, libev) must be a quoted interface name.","interface（出站网卡，libev）必须是带引号的网卡名。","Quote the interface name, e.g. \"eth0\", or delete the key.","把网卡名加上引号，比如 \"eth0\"，或者删掉这一项。",'\"interface\": \"eth0\"'),
 ("shadowsocks/nofile-invalid","error","nofile is invalid","nofile 无效","nofile (open-file limit, rust) must be a non-negative whole number.","nofile（打开文件上限，rust）必须是非负整数。","Write nofile as a plain whole number, or delete it for the default.","把 nofile 写成纯整数，或者删掉用默认值。",'\"nofile\": 10240'),
 ("shadowsocks/keep-alive-invalid","error","keep-alive value is invalid","keep-alive 的值无效","keep-alive / tcp_keep_alive must be a non-negative number of seconds.","keep-alive / tcp_keep_alive 必须是非负的秒数。","Write it as a plain number of seconds, or delete it.","写成纯秒数，或者删掉这一项。",'\"tcp_keep_alive\": 15'),
 ("shadowsocks/tunnel-address-invalid","error","tunnel_address is invalid","tunnel_address 无效","tunnel_address (ss-tunnel destination) must be host:port with a valid port.","tunnel_address（ss-tunnel 目标）必须是 host:port 且端口有效。","Write it as example.com:53 style host:port.","写成 example.com:53 这样的 host:port。",'\"tunnel_address\": \"example.com:53\"'),
 ("shadowsocks/disabled-type","error","disabled is not true/false","disabled 不是 true/false","disabled must be a JSON boolean (true/false without quotes).","disabled 必须是 JSON 布尔值（true/false，不加引号）。","Write \"disabled\": true or false, without quotes.","写成 \"disabled\": true 或 false，不要加引号。",'\"disabled\": false'),
 ("shadowsocks/remarks-type","error","remarks/name is not text","remarks/name 不是字符串","remarks / remark / name must be a quoted label string.","remarks / remark / name 必须是带引号的标签字符串。","Quote the label, or delete the key.","把标签加上引号，或者删掉这一项。",'\"remarks\": \"Tokyo\"'),
 ("shadowsocks/local-udp-port-invalid","error","local_udp_port is invalid","local_udp_port 无效","local_udp_port must be a whole number between 1 and 65535.","local_udp_port 必须是 1 到 65535 之间的整数。","Fix local_udp_port to a valid port number.","把 local_udp_port 改成有效的端口号。",'\"local_udp_port\": 1080'),
]))

DEFS.update(_d([
 ("v2ray/alter-id-nonzero","warn","VMess alterId > 0 (legacy handshake)","VMess alterId 大于 0（旧版握手）","alterId > 0 selects the legacy non-AEAD VMess handshake: weaker, deprecated, and it depends on both clocks agreeing (time sync) or authentication fails mysteriously. Modern VMess uses alterId 0 (AEAD) and needs no clock agreement beyond TLS.","alterId 大于 0 会用旧版非 AEAD 的 VMess 握手：更弱、已过时，而且依赖两边时钟一致（时间同步），时钟偏了认证会莫名失败。现代 VMess 用 alterId 0（AEAD）。","Set alterId to 0 on both server and client together.","服务端和客户端一起把 alterId 改成 0。",'\"alterId\": 0'),
 ("v2ray/alter-id-invalid","error","alterId is not a valid number","alterId 不是有效数字","alterId must be a whole number >= 0 (0 for AEAD VMess).","alterId 必须是大于等于 0 的整数（AEAD VMess 用 0）。","Write \"alterId\": 0 without quotes.","写成 \"alterId\": 0，不要加引号。",'\"alterId\": 0'),
 ("v2ray/mtproto-secret-missing","error","MTProto inbound has no secret","MTProto 入站没有 secret","An mtproto inbound needs users with a secret; without one nobody (or, worse, anybody) can use it as a Telegram proxy.","mtproto 入站需要带 secret 的 users；没有 secret，要么没人能用，要么任何人都能拿它当 Telegram 代理。","Add users with a generated 32-hex-character secret.","加上 users，secret 用生成的 32 位十六进制字符串。",'\"users\": [{ \"secret\": \"0123456789abcdef0123456789abcdef\" }]'),
 ("v2ray/mtproto-secret-invalid","error","MTProto secret format is wrong","MTProto secret 格式不对","An MTProto secret is 32 hex characters, optionally prefixed dd (random padding) or ee plus a hex-encoded domain (fake-TLS). Other shapes are rejected.","MTProto secret 是 32 位十六进制，可带 dd 前缀（随机填充）或 ee 前缀加十六进制域名（fake-TLS）。其他形状会被拒绝。","Generate a fresh 32-hex secret and use it on both sides.","重新生成一个 32 位十六进制 secret，两边用同一个。",'\"secret\": \"0123456789abcdef0123456789abcdef\"'),
 ("v2ray/mtproto-secret-weak","warn","MTProto secret looks non-random","MTProto secret 看起来不是随机的","This secret is all one character or a simple sequence — a copied placeholder anyone can guess.","这个 secret 全是同一个字符或简单数列——是抄来的占位符，谁都能猜到。","Generate a random 32-hex secret and keep it private.","生成随机的 32 位十六进制 secret，并保密。",'\"secret\": \"generated-32-hex-secret\"'),
 ("v2ray/quic-transport-deprecated","warn","QUIC transport is deprecated in V2Ray","V2Ray 的 QUIC 传输已过时","streamSettings network quic is the old V2Ray QUIC transport: deprecated, removed from Xray, and poorly maintained. It also pins you to V2Ray-only builds.","streamSettings 的 network quic 是 V2Ray 旧版 QUIC 传输：已过时，Xray 已移除，维护也少。它还会把你绑死在只有 V2Ray 的构建上。","Move to tcp+tls, ws+tls or grpc+tls, which both cores support.","换成 tcp+tls、ws+tls 或 grpc+tls，两个核心都支持。",'\"network\": \"tcp\"'),
 ("v2ray/quic-security-none","warn","QUIC transport without encryption","QUIC 传输没加密","quicSettings security none leaves the QUIC layer unencrypted; combined with VMess security none the traffic is effectively plaintext.","quicSettings 的 security 是 none，QUIC 层不加密；再配上 VMess security none，流量基本就是明文。","Set quicSettings security to aes-128-gcm or chacha20-poly1305 with a key, or change transport.","把 quicSettings 的 security 改成 aes-128-gcm 或 chacha20-poly1305 并配 key，或者换传输方式。",'\"quicSettings\": { \"security\": \"aes-128-gcm\" }'),
 ("v2ray/quic-key-missing","warn","QUIC security without a key","QUIC 开了加密但没 key","quicSettings names an encryption security but gives no key, so the transport cannot start or falls back insecurely.","quicSettings 写了加密方式却没给 key，传输要么起不来，要么不安全地回退。","Add the same quicSettings key on both sides.","两边加上同一个 quicSettings key。",'\"quicSettings\": { \"security\": \"aes-128-gcm\", \"key\": \"shared-key\" }'),
 ("v2ray/legacy-singular-inbound","warn","Legacy singular inbound/outbound format","旧版单数 inbound/outbound 格式","Top-level singular inbound/outbound is the pre-v4 V2Ray format; modern V2Ray and Xray use inbounds/outbounds lists, and current builds may ignore the singular keys.","顶层单数 inbound/outbound 是 v4 之前的 V2Ray 格式；现代 V2Ray 和 Xray 用 inbounds/outbounds 列表，新构建可能忽略单数键。","Convert inbound/outbound to inbounds/outbounds lists.","把 inbound/outbound 转换成 inbounds/outbounds 列表。",'\"inbounds\": [{ \"protocol\": \"socks\" }]'),
 ("v2ray/legacy-detour","warn","Legacy inboundDetour/outboundDetour","旧版 inboundDetour/outboundDetour","inboundDetour/outboundDetour are legacy V2Ray keys replaced by inbounds/outbounds plus routing rules; current builds may ignore them, silently dropping that listener or exit.","inboundDetour/outboundDetour 是旧版 V2Ray 键，已被 inbounds/outbounds 加路由规则取代；新构建可能忽略它们，悄悄丢掉那个监听或出口。","Move detour entries into inbounds/outbounds and route with rules.","把 detour 条目移到 inbounds/outbounds，用路由规则分流。",'\"outbounds\": [{ \"protocol\": \"freedom\", \"tag\": \"direct\" }]'),
 ("v2ray/reality-xray-only","warn","REALITY does not exist in V2Ray","V2Ray 没有 REALITY","streamSettings security reality is an Xray feature; current V2Ray loads the config but silently ignores the REALITY settings, so the connection is not protected the way this config says.","streamSettings 的 security 写 reality 是 Xray 的功能；当前 V2Ray 能加载配置但会静默忽略 REALITY 设置，连接并没有按配置说的那样受保护。","Use Xray for REALITY nodes, or switch this node to tls in V2Ray.","REALITY 节点改用 Xray，或者在 V2Ray 里把这个节点改成 tls。",'"security": "tls"'),
 ("v2ray/flow-xray-only","warn","xtls flow does not exist in V2Ray","V2Ray 没有 xtls flow","flow xtls-rprx-* is Xray-only; current V2Ray loads the config but silently ignores the flow, so the node does not behave as written.","flow xtls-rprx-* 是 Xray 独有的；当前 V2Ray 能加载配置但会静默忽略 flow，节点行为和写的不一样。","Remove flow for V2Ray, or run this config with Xray.","在 V2Ray 里删掉 flow，或者用 Xray 运行这份配置。",'"flow": ""'),
 ("v2ray/xhttp-xray-only","error","xhttp transport does not exist in V2Ray","V2Ray 没有 xhttp 传输","streamSettings network xhttp (splithttp) is Xray-only; V2Ray cannot run this config.","streamSettings 的 network xhttp（splithttp）是 Xray 独有的；V2Ray 跑不了这份配置。","Run this config with Xray, or switch network to ws/grpc/tcp for V2Ray.","这份配置用 Xray 跑，或者为 V2Ray 把 network 改成 ws/grpc/tcp。",'\"network\": \"ws\"'),
 ("v2ray/httpupgrade-xray-only","error","httpupgrade transport does not exist in V2Ray","V2Ray 没有 httpupgrade 传输","streamSettings network httpupgrade is an Xray transport; current V2Ray rejects the config at startup (unknown transport protocol).","streamSettings 的 network 写 httpupgrade 是 Xray 的传输方式；当前 V2Ray 启动时直接拒绝这份配置（不认识的传输协议）。","Use ws/grpc/h2 in V2Ray, or run this config with Xray.","在 V2Ray 里改用 ws/grpc/h2，或者用 Xray 运行这份配置。",'"network": "ws"'),
 ("v2ray/mtproto-removed","error","mtproto protocol was removed from V2Ray","mtproto 协议已从 V2Ray 移除","Current V2Ray no longer ships the mtproto protocol in either direction and rejects the config at startup; the secret settings below have no effect.","当前 V2Ray 已经不再包含 mtproto 协议（入站出站都没有），启动时直接拒绝这份配置；下面的 secret 设置不会生效。","Remove the mtproto node, or pin an old V2Ray release that still ships it.","删掉 mtproto 节点，或者固定使用仍包含它的旧版 V2Ray。",'"protocol": "socks"'),
 ("v2ray/vmess-security-none","warn","VMess security none (no encryption)","VMess security 是 none（不加密）","VMess user security none disables VMess encryption; it is only safe inside an already-encrypted transport (tls), and a plaintext transport then exposes everything.","VMess 用户 security 是 none 会关掉 VMess 加密；只有放在已加密的传输（tls）里才安全，配明文传输就全暴露了。","Use security auto (or aes-128-gcm / chacha20-poly1305), or ensure security tls on the transport.","用 security auto（或 aes-128-gcm / chacha20-poly1305），或者确保传输层是 tls。",'\"security\": \"auto\"'),
 ("v2ray/vmess-security-unknown","warn","Unknown VMess security","不认识的 VMess security","VMess user security is not auto/aes-128-gcm/chacha20-poly1305/none/zero; current V2Ray loads the config and silently falls back, so the encryption is not what this config says.","VMess 用户的 security 不是 auto/aes-128-gcm/chacha20-poly1305/none/zero；当前 V2Ray 能加载配置并静默回退，实际加密和写的不一样。","Set security to auto (or aes-128-gcm).","把 security 改成 auto（或 aes-128-gcm）。",'"security": "auto"'),
 ("v2ray/vless-decryption-missing","info","VLESS decryption not written","没写 VLESS decryption","A VLESS inbound normally writes \"decryption\": \"none\" explicitly; omitting it relies on the core default and confuses converters that expect the field.","VLESS 入站通常明确写 \"decryption\": \"none\"；不写就靠核心默认值，期待这个字段的转换工具也会糊涂。","Add \"decryption\": \"none\" to the VLESS inbound settings.","在 VLESS 入站 settings 里加上 \"decryption\": \"none\"。",'\"decryption\": \"none\"'),
 ("v2ray/vless-decryption-not-none","error","VLESS decryption is not none","VLESS decryption 不是 none","VLESS has no built-in encryption, so decryption must be \"none\"; any other value is rejected (encryption, if wanted, comes from tls/reality transport).","VLESS 本身不加密，所以 decryption 必须是 \"none\"；其他值会被拒绝（想要加密靠 tls/reality 传输层）。","Set decryption to \"none\" and use tls transport for encryption.","把 decryption 改成 \"none\"，加密用 tls 传输。",'\"decryption\": \"none\"'),
 ("v2ray/ss2022-method-unsupported","error","2022-blake3 methods do not exist in V2Ray","V2Ray 没有 2022-blake3 方法","V2Ray does not know the Shadowsocks 2022-blake3 methods and rejects the config at startup (unknown cipher method, kernel-measured on 5.53.0).","V2Ray 不认识 Shadowsocks 的 2022-blake3 方法，启动时直接拒绝这份配置（unknown cipher method，5.53.0 内核实测）。","Run this node with Xray/sing-box/mihomo, or switch the method to chacha20-ietf-poly1305 / aes-256-gcm for V2Ray.","这个节点改用 Xray/sing-box/mihomo 运行，或者为 V2Ray 把 method 换成 chacha20-ietf-poly1305 / aes-256-gcm。",'"method": "chacha20-ietf-poly1305"'),
]))

SS_CODES = tuple(c for c in DEFS if c.startswith("shadowsocks/"))
V2RAY_CODES = tuple(c for c in DEFS if c.startswith("v2ray/"))

# --------------------------------------------------------------------------- #
# Cipher tables (shadowsocks.org + libev/rust cipher lists)
# --------------------------------------------------------------------------- #

SS2022_KEY_BYTES = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}
_AEAD = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "aes-128-ccm", "aes-192-ccm", "aes-256-ccm",
    "aes-128-gcm-siv", "aes-256-gcm-siv",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "chacha8-ietf-poly1305", "xchacha8-ietf-poly1305",
    "lea-128-gcm", "lea-192-gcm", "lea-256-gcm",
}
_STREAM = {
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "aes-128-ofb", "aes-192-ofb", "aes-256-ofb",
    "aes-128-cfb128", "aes-192-cfb128", "aes-256-cfb128",
    "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb",
    "aes-128-cfb1", "aes-192-cfb1", "aes-256-cfb1",
    "aes-128-cfb8", "aes-192-cfb8", "aes-256-cfb8",
    "camellia-128-ctr", "camellia-192-ctr", "camellia-256-ctr",
    "camellia-128-cfb1", "camellia-192-cfb1", "camellia-256-cfb1",
    "camellia-128-cfb8", "camellia-192-cfb8", "camellia-256-cfb8",
    "camellia-128-ofb", "camellia-192-ofb", "camellia-256-ofb",
    "chacha20", "chacha20-ietf", "xchacha20", "salsa20",
}
_BROKEN = {"table", "rc4", "rc4-md5", "bf-cfb", "des-cfb", "idea-cfb", "seed-cfb",
           "rc2-cfb", "cast5-cfb"}
_NONE = {"none", "plain", "dummy"}
KNOWN_METHODS = _AEAD | _STREAM | _BROKEN | _NONE | set(SS2022_KEY_BYTES)
_KEY_BYTES = {
    "aes-128-gcm": 16, "aes-192-gcm": 24, "aes-256-gcm": 32,
    "aes-128-ccm": 16, "aes-192-ccm": 24, "aes-256-ccm": 32,
    "chacha20-ietf-poly1305": 32, "xchacha20-ietf-poly1305": 32,
    **SS2022_KEY_BYTES,
}
_COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "111111", "000000",
    "shadowsocks", "letmein", "admin", "test", "secret", "changeme",
    "your-password", "your_password", "mypassword", "barfoo", "example",
}
_KNOWN_PLUGINS = {
    "obfs-local", "obfs-server", "simple-obfs", "v2ray-plugin",
    "xray-plugin", "kcptun", "cloak", "ck-client", "ck-server",
    "gost-plugin", "shadow-tls", "shadowtls", "qtun", "rabbit",
    "hysteria", "tuic", "wireguard", "simple-tls", "goquiet",
    "microsocks", "redsocks",
}
_LOCAL_PROTOCOLS = {"socks", "http", "tunnel", "redir", "dns",
                    "tun"}
# Broad allowlist: libev + rust + SIP008/Android spellings.  Unknown keys
# only ever warn, so a missed legitimate field costs a warning, never
# an error -- but keep this list generous to avoid noise.
_TOP_KEYS = {
    "server", "server_port", "local_address", "local_port",
    "local_udp_address", "local_udp_port", "password", "key", "method",
    "timeout", "udp_timeout", "fast_open", "reuse_port", "no_delay",
    "mptcp", "mode", "plugin", "plugin_opts", "plugin_args",
    "plugin_mode", "nameserver", "dns", "ipv6_first", "ipv6_only",
    "acl", "manager_address", "manager_port", "port_password",
    "servers", "locals", "user", "interface", "remarks", "remark",
    "name", "disabled", "nofile", "keep_alive", "tcp_keep_alive",
    "tunnel_address", "daemon", "pid_file", "verbose", "log_level",
    "workers", "bind_addr", "bind_address", "outbound_bind_addr",
    "bind_interface", "outbound_interface", "udp_bind_addr",
    "tcp_redir", "udp_redir", "redir_address", "redir_port",
    "group", "id", "created", "bytes_used", "bytes_remaining",
    "traffic_limit", "data_limit", "expiry", "route", "remote_dns",
    "ipv6", "udp", "tcp", "fingerprint", "udp_over_tcp", "auth",
    "protocol", "socks5_address", "socks5_port", "socks5_username",
    "socks5_password", "proxy", "outbound_proxy", "balancer",
    "online_config", "sip008", "security", "obfs", "obfs_param",
    "protocol_param", "ssr_protocol", "ssr_obfs",
}
_SERVER_KEYS = _TOP_KEYS | {"weight", "tag"}
_LOCAL_KEYS = _TOP_KEYS | {
    "protocol", "local_dns_address", "local_dns_port",
    "remote_dns_address", "remote_dns_port", "fake_dns_ipv4_network",
    "fake_dns_ipv6_network", "tun_interface_name", "tun_interface_address",
    "tun_interface_destination", "username", "password",
    "socks5_username", "socks5_password",
}
_PLACEHOLDER = re.compile(r"^\$\{[^}]+\}$")
_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$")
_PREDEFINED_DNS = {"google", "cloudflare", "cloudflare_tls", "quad9",
                   "opendns", "system", "localhost"}


class _Emit:
    """Collect (code, path, detail); detail never carries secrets."""

    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str]] = []

    def __call__(self, code: str, path: str = "", detail: str = "") -> None:
        assert code in DEFS, code
        if len(self.rows) < 2000:
            self.rows.append((code, path, _clean(detail)[:80]))


def _finish(rows: list[tuple[str, str, str]]) -> list[Finding]:
    sev = {"error": Severity.ERROR, "warn": Severity.WARN,
           "info": Severity.INFO}
    seen: set[tuple[str, str]] = set()
    findings: list[Finding] = []
    for code, path, detail in rows:
        if (code, path) in seen:
            continue
        seen.add((code, path))
        severity, _t, _zt, problem, _zp, fix, _zf, _ex = DEFS[code]
        message = problem + (f" ({detail})" if detail else "")
        findings.append(Finding(sev[severity], code, _clean(message),
                                _clean(path), _clean(fix)))
    order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    return _enrich(sorted(findings,
                          key=lambda f: (order[f.severity], f.code, f.path,
                                         f.message)))


def _placeholder(value: Any) -> bool:
    return isinstance(value, str) and bool(_PLACEHOLDER.match(value.strip()))


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _weak_password(value: str) -> bool:
    low = value.strip().lower()
    return (len(value) < 12 or low in _COMMON_PASSWORDS
            or len(set(value)) == 1
            or value in ("0123456789", "abcdefghij", "1234567890"))


def _b64_decode(value: str) -> bytes | None:
    return decode_b64_tolerant(value.strip())


def _host_ok(host: str) -> bool:
    host = host.strip().strip("[]")
    if not host or any(ch.isspace() for ch in host):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_HOSTNAME.match(host))


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _split_host_port(value: str) -> tuple[str, str | None]:
    text = value.strip()
    if text.startswith("[") and "]" in text:
        host, rest = text[1:text.index("]")], text[text.index("]") + 1:]
        return host, rest[1:] if rest.startswith(":") else None
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        return host, port
    return text, None


def _public_host(host: str) -> bool:
    host = host.strip().strip("[]")
    if host in ("0.0.0.0", "::", "*"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host not in ("localhost",)
    if is_unspecified_ip(ip):
        return True
    return not (is_loopback_ip(ip) or is_private_ip(ip)
                or is_link_local_ip(ip))


def _check_bool(e: _Emit, cfg: dict, key: str, code: str, base: str) -> None:
    if key in cfg and not isinstance(cfg[key], bool) \
            and not _placeholder(cfg[key]):
        e(code, f"{base}{key}")


def _audit_method_password(e: _Emit, entry: dict, base: str,
                           require_password: bool) -> str:
    """Method + password/key checks; returns normalised method ('' if bad)."""
    method_raw = entry.get("method")
    method = ""
    if method_raw is None:
        e("shadowsocks/method-missing", f"{base}method")
    elif not isinstance(method_raw, str):
        e("shadowsocks/method-type", f"{base}method")
    elif _placeholder(method_raw):
        method = ""
    else:
        lowered = method_raw.strip().lower()
        if lowered in KNOWN_METHODS:
            method = lowered
            if method_raw.strip() != lowered:
                e("shadowsocks/method-case", f"{base}method", method_raw.strip())
        else:
            e("shadowsocks/method-unknown", f"{base}method",
              method_raw.strip()[:40])
        if method in _NONE:
            e("shadowsocks/method-none", f"{base}method", method)
        elif method in _BROKEN:
            e("shadowsocks/method-broken-cipher", f"{base}method", method)
        elif method in _STREAM:
            e("shadowsocks/method-stream-cipher", f"{base}method", method)

    password = entry.get("password")
    key = entry.get("key")
    if password is not None and key is not None:
        e("shadowsocks/key-and-password", f"{base}key")
    if key is not None and not _placeholder(key):
        decoded = _b64_decode(key) if isinstance(key, str) else None
        want = _KEY_BYTES.get(method)
        if decoded is None or (want is not None and len(decoded) != want) \
                or (want is None and len(decoded) < 16):
            e("shadowsocks/key-invalid", f"{base}key")
    if password is None:
        if require_password and key is None:
            e("shadowsocks/password-missing", f"{base}password")
        return method
    if not isinstance(password, str):
        e("shadowsocks/password-type", f"{base}password")
        return method
    if _placeholder(password):
        return method
    if password == "":
        e("shadowsocks/password-empty", f"{base}password")
        return method
    if password != password.strip():
        e("shadowsocks/password-whitespace", f"{base}password")
    if method in SS2022_KEY_BYTES:
        want = SS2022_KEY_BYTES[method]
        # Kernel-measured grammar (shadowsocks-rust 1.25.0,
        # ss2022_literal): standard alphabet, padding optional,
        # no whitespace or URL alphabet; EIH colon chain only
        # for the aes methods, each part exactly the key length.
        from .ss2022_literal import _decode_rust, rust_chain_parts
        decoded_parts = rust_chain_parts(method, password)
        if decoded_parts is None:
            if all(_decode_rust(p) is not None
                   for p in password.split(":")):
                e("shadowsocks/ss2022-password-length",
                  f"{base}password", f"need {want} bytes")
            else:
                e("shadowsocks/ss2022-password-not-base64",
                  f"{base}password")
        else:
            for d in decoded_parts:
                if d and (len(set(d)) == 1
                          or list(d) == list(range(len(d)))):
                    e("shadowsocks/ss2022-password-weak-key",
                      f"{base}password")
                    break
    elif _weak_password(password):
        e("shadowsocks/password-weak", f"{base}password")
    return method


def _audit_plugin(e: _Emit, entry: dict, base: str) -> None:
    plugin = entry.get("plugin")
    opts = entry.get("plugin_opts")
    if opts is not None and plugin is None:
        e("shadowsocks/plugin-opts-without-plugin", f"{base}plugin_opts")
    if plugin is not None:
        if not isinstance(plugin, str):
            e("shadowsocks/plugin-type", f"{base}plugin")
            plugin = None
        elif plugin.strip() == "":
            e("shadowsocks/plugin-empty", f"{base}plugin")
            plugin = None
        elif not _placeholder(plugin):
            name = plugin.strip().replace("\\", "/").rsplit("/", 1)[-1]
            name = re.sub(r"\.exe$", "", name.lower())
            if name not in _KNOWN_PLUGINS:
                e("shadowsocks/plugin-unknown", f"{base}plugin", name)
    opts_text = ""
    if opts is not None:
        if not isinstance(opts, str):
            e("shadowsocks/plugin-opts-type", f"{base}plugin_opts")
        else:
            opts_text = opts
            if opts and (opts.startswith(";") or opts.endswith(";")
                         or ";;" in opts or "\n" in opts or "\r" in opts):
                e("shadowsocks/plugin-opts-malformed", f"{base}plugin_opts")
    if isinstance(plugin, str) and plugin.strip():
        name = plugin.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
        segments = [s.strip() for s in opts_text.split(";") if s.strip()]
        keys = {s.split("=", 1)[0].strip().lower() for s in segments}
        if name in ("obfs-local", "simple-obfs", "obfs-server") \
                and "obfs" not in keys:
            e("shadowsocks/plugin-obfs-mode-missing", f"{base}plugin_opts")
        if name in ("v2ray-plugin", "xray-plugin") \
                and "tls" in keys and "host" not in keys:
            e("shadowsocks/plugin-tls-no-host", f"{base}plugin_opts")
    args = entry.get("plugin_args")
    if args is not None and not (isinstance(args, list)
                                 and all(isinstance(a, str) for a in args)):
        e("shadowsocks/plugin-args-type", f"{base}plugin_args")
    pmode = entry.get("plugin_mode")
    if pmode is not None and str(pmode).strip() not in (
            "tcp_and_udp", "tcp_only", "udp_only"):
        e("shadowsocks/plugin-mode-unknown", f"{base}plugin_mode",
          str(pmode)[:40])


def _audit_mode(e: _Emit, entry: dict, base: str) -> str:
    mode = entry.get("mode")
    if mode is None or _placeholder(mode):
        return ""
    if not isinstance(mode, str) or mode.strip() not in (
            "tcp_only", "udp_only", "tcp_and_udp"):
        e("shadowsocks/mode-unknown", f"{base}mode", str(mode)[:40])
        return ""
    normalised = mode.strip().lower()
    if normalised == "udp_only":
        e("shadowsocks/mode-udp-only", f"{base}mode")
    return normalised


def _audit_server_entry(e: _Emit, entry: dict, base: str,
                        require_password: bool = True) -> None:
    server = entry.get("server")
    if server is None:
        e("shadowsocks/server-missing", f"{base}server")
    elif _placeholder(server):
        pass
    elif isinstance(server, list):
        if not server or not all(isinstance(s, str) for s in server):
            e("shadowsocks/server-type", f"{base}server")
        elif any(not _host_ok(s) for s in server):
            e("shadowsocks/server-invalid", f"{base}server")
    elif not isinstance(server, str):
        e("shadowsocks/server-type", f"{base}server")
    elif server.strip() == "" or "://" in server \
            or any(ch.isspace() for ch in server.strip()):
        e("shadowsocks/server-invalid", f"{base}server")
    else:
        host, port = _split_host_port(server.strip())
        # A bare IPv6 address contains many colons and no port; only a
        # single-colon host:port (or [v6]:port) counts as embedded port.
        if port is not None and is_ascii_digits(port) and _host_ok(host):
            e("shadowsocks/server-contains-port", f"{base}server")
        elif not _host_ok(server.strip()):
            e("shadowsocks/server-invalid", f"{base}server")

    port = entry.get("server_port")
    if port is None:
        e("shadowsocks/server-port-missing", f"{base}server_port")
    elif _placeholder(port):
        pass
    elif not _is_int(port):
        e("shadowsocks/server-port-type", f"{base}server_port")
    elif not 1 <= port <= 65535:
        e("shadowsocks/server-port-out-of-range", f"{base}server_port",
          str(port))
    elif port < 1024:
        e("shadowsocks/server-port-privileged", f"{base}server_port",
          str(port))

    _audit_method_password(e, entry, base, require_password)
    _audit_plugin(e, entry, base)
    mode = _audit_mode(e, entry, base)
    _check_bool(e, entry, "fast_open", "shadowsocks/fast-open-type", base)
    _check_bool(e, entry, "reuse_port", "shadowsocks/reuse-port-type", base)
    _check_bool(e, entry, "disabled", "shadowsocks/disabled-type", base)
    if entry.get("fast_open") is True and mode == "udp_only":
        e("shadowsocks/fast-open-udp-only", f"{base}fast_open")
    for key in ("remarks", "remark", "name"):
        if key in entry and not isinstance(entry[key], str):
            e("shadowsocks/remarks-type", f"{base}{key}")


def _audit_local_entry(e: _Emit, entry: dict, base: str,
                       top_level: bool = False) -> tuple[str, int] | None:
    """Local listener checks; returns (addr, port) for duplicate checks."""
    addr = entry.get("local_address")
    port = entry.get("local_port")
    addr_text = "127.0.0.1"
    if addr is not None:
        if not isinstance(addr, str):
            e("shadowsocks/local-address-type", f"{base}local_address")
        elif _placeholder(addr):
            pass
        elif not _host_ok(addr.strip()) or "://" in addr:
            e("shadowsocks/local-address-invalid", f"{base}local_address")
        else:
            addr_text = addr.strip().strip("[]")
            # Only a client listener (local_port present, or a locals[]
            # entry) is an open proxy; on a server local_address is a
            # bind/outbound address where 0.0.0.0 is normal.
            if (port is not None or not top_level) \
                    and _public_host(addr_text):
                e("shadowsocks/local-address-public",
                  f"{base}local_address")
    elif port is not None and not top_level:
        pass  # locals[] default bind is implementation-defined; stay quiet
    if addr is not None and port is None and top_level:
        e("shadowsocks/local-address-without-port", f"{base}local_address")
    port_ok = None
    if port is not None and not _placeholder(port):
        if not _is_int(port):
            e("shadowsocks/local-port-type", f"{base}local_port")
        elif not 1 <= port <= 65535:
            e("shadowsocks/local-port-out-of-range", f"{base}local_port",
              str(port))
        else:
            port_ok = port
            if port < 1024:
                e("shadowsocks/local-port-privileged", f"{base}local_port",
                  str(port))
    udp_port = entry.get("local_udp_port")
    if udp_port is not None and not _placeholder(udp_port) \
            and not (_is_int(udp_port) and 1 <= udp_port <= 65535):
        e("shadowsocks/local-udp-port-invalid", f"{base}local_udp_port")
    protocol = entry.get("protocol")
    if protocol is not None and not top_level \
            and str(protocol).strip() not in _LOCAL_PROTOCOLS:
        e("shadowsocks/local-protocol-unknown", f"{base}protocol",
          str(protocol)[:40])
    if port_ok is not None:
        return (addr_text.lower(), port_ok)
    return None


def _audit_nameserver(e: _Emit, cfg: dict, base: str = "") -> None:
    for key in ("nameserver", "dns"):
        if key not in cfg:
            continue
        value = cfg[key]
        path = f"{base}{key}"
        if _placeholder(value):
            continue
        if isinstance(value, list):
            items = value
            if not all(isinstance(v, str) for v in items):
                e("shadowsocks/nameserver-type", path)
                continue
        elif isinstance(value, str):
            items = [part.strip() for part in value.split(",")]
        else:
            e("shadowsocks/nameserver-type", path)
            continue
        for item in items:
            if not item:
                e("shadowsocks/nameserver-invalid", path)
                continue
            low = item.lower()
            if low in _PREDEFINED_DNS:
                if low in ("google", "cloudflare"):
                    e("shadowsocks/nameserver-plaintext", path, low)
                continue
            encrypted = low.startswith(("tls://", "https://", "quic://",
                                        "h3://", "unix://"))
            rest = re.sub(r"^[a-z0-9+.-]+://", "", item)
            host, port = _split_host_port(rest.split("/")[0])
            # The rust `dns` field only accepts IPs, scheme URLs or
            # predefined names; a bare hostname is rejected at
            # startup (measured shadowsocks-rust 1.25.0).  The libev
            # `nameserver` field resolves hostnames, so it is exempt.
            bare_hostname = key == "dns" and "://" not in item \
                and not _is_ip(host)
            if bare_hostname or not _host_ok(host) or (port is not None
                                      and not (is_ascii_digits(port)
                                               and 1 <= int(port) <= 65535)):
                e("shadowsocks/nameserver-invalid", path)
            elif not encrypted and _public_host(host):
                e("shadowsocks/nameserver-plaintext", path)


def _audit_global(e: _Emit, cfg: dict) -> None:
    timeout = cfg.get("timeout")
    if timeout is not None and not _placeholder(timeout):
        if not _is_number(timeout):
            e("shadowsocks/timeout-type", "timeout")
        elif timeout <= 0 or timeout > 86400:
            e("shadowsocks/timeout-out-of-range", "timeout", str(timeout))
        elif timeout < 10:
            e("shadowsocks/timeout-too-small", "timeout", str(timeout))
        elif timeout > 3600:
            e("shadowsocks/timeout-huge", "timeout", str(timeout))
    udp_timeout = cfg.get("udp_timeout")
    if udp_timeout is not None and not _placeholder(udp_timeout):
        if not _is_number(udp_timeout) or udp_timeout <= 0 \
                or udp_timeout > 86400:
            e("shadowsocks/udp-timeout-invalid", "udp_timeout")
        elif udp_timeout > 3600:
            e("shadowsocks/udp-timeout-huge", "udp_timeout",
              str(udp_timeout))
    _check_bool(e, cfg, "no_delay", "shadowsocks/no-delay-type", "")
    _check_bool(e, cfg, "mptcp", "shadowsocks/mptcp-type", "")
    _check_bool(e, cfg, "ipv6_first", "shadowsocks/ipv6-first-type", "")
    _check_bool(e, cfg, "ipv6_only", "shadowsocks/ipv6-only-type", "")
    if cfg.get("ipv6_first") is True and cfg.get("ipv6_only") is True:
        e("shadowsocks/ipv6-flags-redundant", "ipv6_first")
    _audit_nameserver(e, cfg)
    acl = cfg.get("acl")
    if acl is not None:
        if not isinstance(acl, str):
            e("shadowsocks/acl-type", "acl")
        elif acl.strip() == "":
            e("shadowsocks/acl-empty", "acl")
    # Manager API
    manager = cfg.get("manager_address")
    manager_port = cfg.get("manager_port")
    if manager_port is not None and not _placeholder(manager_port):
        if not (_is_int(manager_port) and 1 <= manager_port <= 65535):
            e("shadowsocks/manager-port-invalid", "manager_port")
        elif manager is None:
            e("shadowsocks/manager-port-without-address", "manager_port")
    if manager is not None and not _placeholder(manager):
        if not isinstance(manager, str) or manager.strip() == "" \
                or any(ch.isspace() for ch in manager.strip()):
            e("shadowsocks/manager-address-invalid", "manager_address")
        elif manager.strip().startswith("/"):
            pass  # unix socket: local only
        else:
            host, port = _split_host_port(manager.strip())
            if not _host_ok(host) or (port is not None
                                      and not (is_ascii_digits(port)
                                               and 1 <= int(port) <= 65535)):
                e("shadowsocks/manager-address-invalid", "manager_address")
            elif _public_host(host):
                e("shadowsocks/manager-address-public", "manager_address")
    user = cfg.get("user")
    if user is not None:
        if not isinstance(user, str):
            e("shadowsocks/user-type", "user")
        elif user.strip().lower() in ("root", "0"):
            e("shadowsocks/user-root", "user")
    interface = cfg.get("interface")
    if interface is not None and not (isinstance(interface, str)
                                      and interface.strip()):
        e("shadowsocks/interface-type", "interface")
    nofile = cfg.get("nofile")
    if nofile is not None and not _placeholder(nofile) \
            and not (_is_int(nofile) and nofile >= 0):
        e("shadowsocks/nofile-invalid", "nofile")
    for key in ("keep_alive", "tcp_keep_alive"):
        value = cfg.get(key)
        if value is not None and not _placeholder(value) \
                and not (_is_number(value) and value >= 0):
            e("shadowsocks/keep-alive-invalid", key)
    tunnel = cfg.get("tunnel_address")
    if tunnel is not None and not _placeholder(tunnel):
        ok = False
        if isinstance(tunnel, str):
            host, port = _split_host_port(tunnel.strip())
            ok = bool(_host_ok(host) and port is not None
                      and is_ascii_digits(port) and 1 <= int(port) <= 65535)
        if not ok:
            e("shadowsocks/tunnel-address-invalid", "tunnel_address")
    for key in ("remarks", "remark", "name"):
        if key in cfg and not isinstance(cfg[key], str):
            e("shadowsocks/remarks-type", key)


def audit_shadowsocks(config: Any) -> list[Finding]:
    """Audit a Shadowsocks config (libev single / rust extended)."""
    e = _Emit()
    if not isinstance(config, dict):
        return _enrich([Finding(
            Severity.ERROR, "config/not-object",
            "Top-level config is not a JSON object.", "",
            "Shadowsocks expects a single JSON object at the top level.")])
    cfg = config
    try:
        for key in cfg:
            if str(key) not in _TOP_KEYS:
                e("shadowsocks/unknown-field", str(key), str(key)[:40])
        servers = cfg.get("servers")
        locals_ = cfg.get("locals")
        port_password = cfg.get("port_password")
        manager_only = ("manager_address" in cfg and servers is None
                        and "server" not in cfg and "server_port" not in cfg
                        and port_password is None)
        listen_seen: dict[tuple[str, int], str] = {}

        def note_listen(found, path):
            if found is None:
                return
            if found in listen_seen:
                e("shadowsocks/local-listen-duplicate", path)
            else:
                listen_seen[found] = path

        if servers is not None:
            if not isinstance(servers, list):
                e("shadowsocks/servers-type", "servers")
            elif not servers:
                e("shadowsocks/servers-empty", "servers")
            else:
                endpoints: set[tuple[str, str, str]] = set()
                for i, entry in enumerate(servers):
                    base = f"servers[{i}]."
                    if not isinstance(entry, dict):
                        e("shadowsocks/servers-entry-type", f"servers[{i}]")
                        continue
                    for key in entry:
                        if str(key) not in _SERVER_KEYS:
                            e("shadowsocks/unknown-field", f"{base}{key}",
                              str(key)[:40])
                    _audit_server_entry(e, entry, base)
                    endpoint = (str(entry.get("server", "")).lower(),
                                str(entry.get("server_port", "")),
                                str(entry.get("method", "")).lower())
                    if endpoint in endpoints and endpoint[0]:
                        e("shadowsocks/servers-duplicate", f"servers[{i}]")
                    endpoints.add(endpoint)
                dict_entries = [s for s in servers if isinstance(s, dict)]
                if dict_entries and all(s.get("disabled") is True
                                        for s in dict_entries):
                    e("shadowsocks/servers-all-disabled", "servers")
            # Top-level plugin/mode/fast_open act as defaults in rust.
            _audit_plugin(e, cfg, "")
            mode = _audit_mode(e, cfg, "")
            _check_bool(e, cfg, "fast_open", "shadowsocks/fast-open-type", "")
            _check_bool(e, cfg, "reuse_port",
                        "shadowsocks/reuse-port-type", "")
            if cfg.get("fast_open") is True and mode == "udp_only":
                e("shadowsocks/fast-open-udp-only", "fast_open")
        elif port_password is not None:
            if not isinstance(port_password, dict):
                e("shadowsocks/port-password-type", "port_password")
            elif not port_password:
                e("shadowsocks/port-password-empty", "port_password")
            else:
                for port_key, value in port_password.items():
                    if not (is_ascii_digits(str(port_key))
                            and 1 <= int(port_key) <= 65535) \
                            or not isinstance(value, str) or value == "":
                        e("shadowsocks/port-password-port-invalid",
                          "port_password")
                    elif _weak_password(value) \
                            and str(cfg.get("method", "")).lower() \
                            not in SS2022_KEY_BYTES:
                        e("shadowsocks/port-password-weak", "port_password")
            # Bind address + method still required; password comes from
            # port_password, so do not require the single password.
            _audit_server_entry(e, cfg, "", require_password=False)
            if "server_port" not in cfg:
                # port_password carries the ports; undo the missing-port
                # error for this shape.
                e.rows = [r for r in e.rows
                          if r[0] != "shadowsocks/server-port-missing"]
        elif not manager_only:
            _audit_server_entry(e, cfg, "")
            # Client listener colliding with a loopback server.
            server = cfg.get("server")
            if isinstance(server, str) \
                    and server.strip().strip("[]").lower() in (
                        "127.0.0.1", "localhost", "::1") \
                    and _is_int(cfg.get("local_port")) \
                    and cfg.get("local_port") == cfg.get("server_port"):
                e("shadowsocks/local-server-port-collision", "local_port")

        if locals_ is not None:
            if not isinstance(locals_, list):
                e("shadowsocks/locals-type", "locals")
            elif not locals_:
                e("shadowsocks/locals-empty", "locals")
            else:
                for i, entry in enumerate(locals_):
                    base = f"locals[{i}]."
                    if not isinstance(entry, dict):
                        e("shadowsocks/locals-entry-type", f"locals[{i}]")
                        continue
                    for key in entry:
                        if str(key) not in _LOCAL_KEYS:
                            e("shadowsocks/unknown-field", f"{base}{key}",
                              str(key)[:40])
                    note_listen(_audit_local_entry(e, entry, base),
                                f"{base}local_port")
        if "local_address" in cfg or "local_port" in cfg \
                or "local_udp_port" in cfg:
            note_listen(_audit_local_entry(e, cfg, "", top_level=True),
                        "local_port")
        _audit_global(e, cfg)
    except Exception as exc:  # noqa: BLE001 - crash-proofing boundary
        e.rows.append(("shadowsocks/unknown-field", "",
                       f"check failed: {type(exc).__name__}"))
        # Re-label: a crash is config/check-failed, not unknown-field.
        findings = _finish(e.rows[:-1])
        findings.append(Finding(
            Severity.ERROR, "config/check-failed",
            f"Part of this config could not be checked "
            f"({type(exc).__name__}); that section was skipped.", "",
            "Validate with ss-local/ss-server; please report this as a "
            "ai-proxy-doctor bug."))
        order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
        return _enrich(sorted(findings,
                              key=lambda f: (order[f.severity], f.code,
                                             f.path, f.message)))
    findings = _finish(e.rows)
    try:
        from .hardening import DEFS as _HDEFS, ss_extra
        sev = {"error": Severity.ERROR, "warn": Severity.WARN,
               "info": Severity.INFO}
        seen = {(f.code, f.path) for f in findings}
        for code, path, detail in ss_extra(cfg):
            if (code, path) in seen:
                continue
            severity, _t, _zt, problem, _zp, fix, _zf, _ex = _HDEFS[code]
            message = problem + (f" ({detail})" if detail else "")
            findings.append(Finding(sev[severity], code, _clean(message),
                                    _clean(path), _clean(fix)))
    except Exception:  # noqa: BLE001 - hardening must never crash audit
        pass
    order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    return _enrich(sorted(findings,
                          key=lambda f: (order[f.severity], f.code,
                                         f.path, f.message)))


# --------------------------------------------------------------------------- #
# Detection helpers (used by cores.detect_core)
# --------------------------------------------------------------------------- #

def looks_like_shadowsocks(config: Any) -> bool:
    """Strong Shadowsocks shape: method+server_port, servers[], etc.

    Requires at least two of the distinctive keys so a sing-box/mihomo
    outbound fragment or a Hysteria2 client (server + auth string) is
    never stolen.
    """
    if not isinstance(config, dict):
        return False
    if isinstance(config.get("servers"), list) and any(
            isinstance(s, dict) and "method" in s
            and ("server_port" in s or "password" in s)
            for s in config["servers"]):
        return True
    # Extended rust shape even when malformed (servers/locals are not
    # top-level keys of any other supported core).
    if ("servers" in config or "locals" in config) \
            and "inbounds" not in config and "outbounds" not in config \
            and "proxies" not in config and "dns" not in config:
        return True
    if "port_password" in config and "method" in config:
        return True
    if "manager_address" in config and (
            "method" in config or "servers" in config
            or "manager_port" in config) \
            and "inbounds" not in config and "outbounds" not in config:
        return True
    distinctive = [k for k in ("server_port", "method", "password",
                               "local_port", "plugin_opts")
                   if k in config]
    if "method" in config and "server_port" in config:
        return True
    if "method" in config and "password" in config \
            and ("server" in config or "local_port" in config):
        return True
    return len(distinctive) >= 3 and "inbounds" not in config \
        and "outbounds" not in config and "proxies" not in config


def _iter_nodes(cfg: dict):
    """(path, node) for inbounds/outbounds + legacy singular forms."""
    for section in ("inbounds", "outbounds"):
        for i, node in enumerate(_dicts(cfg.get(section))):
            yield f"{section}[{i}]", node
    for section in ("inbound", "outbound"):
        node = cfg.get(section)
        if isinstance(node, dict):
            yield section, node


def _vmess_users(node: dict):
    settings = node.get("settings") if isinstance(node.get("settings"), dict) \
        else {}
    for i, client in enumerate(_dicts(settings.get("clients"))):
        yield f"settings.clients[{i}]", client
    for i, vnext in enumerate(_dicts(settings.get("vnext"))):
        for j, user in enumerate(_dicts(vnext.get("users"))):
            yield f"settings.vnext[{i}].users[{j}]", user


def looks_like_v2ray(config: Any) -> bool:
    """Strong V2Ray-only markers; ambiguous configs stay Xray.

    V2Ray-only: mtproto protocol, legacy singular inbound/outbound or
    *Detour keys, QUIC transport (removed from Xray), VMess alterId > 0
    (legacy handshake era).  Xray-only markers (REALITY, xtls flow,
    xhttp) veto: a config using them is Xray even if it also carries a
    legacy marker.
    """
    if not isinstance(config, dict):
        return False
    marker = False
    if isinstance(config.get("inbound"), dict) \
            or isinstance(config.get("outbound"), dict) \
            or "inboundDetour" in config or "outboundDetour" in config:
        marker = True
    for _path, node in _iter_nodes(config):
        protocol = str(node.get("protocol", "")).lower()
        stream = node.get("streamSettings") \
            if isinstance(node.get("streamSettings"), dict) else {}
        if str(stream.get("security", "")).lower() == "reality" \
                or "realitySettings" in stream:
            return False
        network = str(stream.get("network", "")).lower()
        if network in ("xhttp", "splithttp"):
            return False
        if protocol == "mtproto":
            marker = True
        if network == "quic" or "quicSettings" in stream:
            marker = True
        settings = node.get("settings") \
            if isinstance(node.get("settings"), dict) else {}
        for _upath, user in _vmess_users(node):
            if str(user.get("flow", "")).lower().startswith("xtls"):
                return False
            alter = user.get("alterId")
            if _is_int(alter) and alter > 0:
                marker = True
        for client in _dicts(settings.get("clients")):
            if str(client.get("flow", "")).lower().startswith("xtls"):
                return False
    return marker


# --------------------------------------------------------------------------- #
# V2Ray engine: Xray checks (shared shape) + V2Ray-specific checks
# --------------------------------------------------------------------------- #

_VMESS_SECURITY = {"auto", "aes-128-gcm", "chacha20-poly1305", "none",
                   "zero"}
_MTPROTO_SECRET = re.compile(
    r"^(?:[0-9a-fA-F]{32}|dd[0-9a-fA-F]{32}"
    r"|ee[0-9a-fA-F]{32}(?:[0-9a-fA-F]{2})+)$")
# Shared-engine codes superseded by v2ray/* equivalents (avoid doubles).
# Shared Xray codes whose values current V2Ray loads and silently
# ignores (measured 5.53.0); downgraded error -> warn in this engine
# only, because Xray rejects the same values at startup.
_V2RAY_SILENTLY_IGNORED = {
    "xray/stream-security-unknown", "xray/tls-fingerprint-unknown",
    "xray/reality-fingerprint-unknown",
    "xray/sockopt-domain-strategy-unknown",
    "xray/freedom-domain-strategy-unknown",
}
_SUPERSEDED = {
    "xray/vmess-alter-id-deprecated", "xray/vmess-security-none",
    "xray/vmess-user-security-unknown", "xray/vless-decryption-empty",
    # 2022-blake3 methods are unknown ciphers in V2Ray; the
    # v2ray/ss2022-method-unsupported error replaces Xray's
    # key-grammar findings for the same node.
    "xray/ss-2022-key-length", "xray/ss-2022-chacha-multi-user",
    "xray/ss-2022-psk-required",
}


def audit_v2ray(config: Any) -> list[Finding]:
    """Audit a V2Ray config: shared Xray-shape checks + V2Ray specifics.

    Ambiguous VMess/VLESS configs auto-detect as Xray (see
    looks_like_v2ray); this engine runs when forced with --core v2ray
    or when a strong V2Ray marker is present.
    """
    from .cores import audit_xray

    if not isinstance(config, dict):
        return audit_xray(config)
    cfg = config
    e = _Emit()
    filter_paths: set[tuple[str, str]] = set()
    try:
        if isinstance(cfg.get("inbound"), dict) \
                or isinstance(cfg.get("outbound"), dict):
            e("v2ray/legacy-singular-inbound",
              "inbound" if isinstance(cfg.get("inbound"), dict)
              else "outbound")
        for key in ("inboundDetour", "outboundDetour"):
            if key in cfg:
                e("v2ray/legacy-detour", key)
        for path, node in _iter_nodes(cfg):
            protocol = str(node.get("protocol", "")).lower()
            settings = node.get("settings") \
                if isinstance(node.get("settings"), dict) else {}
            stream = node.get("streamSettings") \
                if isinstance(node.get("streamSettings"), dict) else {}
            if protocol == "mtproto":
                e("v2ray/mtproto-removed", f"{path}.protocol")
                # Xray engine does not know mtproto; suppress its
                # protocol-unknown error for this node.
                filter_paths.add(("xray/inbound-protocol-unknown",
                                  f"{path}.protocol"))
                filter_paths.add(("xray/outbound-protocol-unknown",
                                  f"{path}.protocol"))
                users = _dicts(settings.get("users"))
                secrets = [u.get("secret") for u in users]
                if not users or all(s is None for s in secrets):
                    e("v2ray/mtproto-secret-missing", f"{path}.settings")
                for i, secret in enumerate(secrets):
                    spath = f"{path}.settings.users[{i}].secret"
                    if secret is None:
                        continue
                    if not isinstance(secret, str) \
                            or not _MTPROTO_SECRET.match(secret.strip()):
                        e("v2ray/mtproto-secret-invalid", spath)
                    else:
                        core_secret = secret.strip().lower()
                        core_secret = re.sub(r"^(dd|ee)", "", core_secret)
                        core_secret = core_secret[:32]
                        if len(set(core_secret)) == 1 \
                                or core_secret in (
                                    "0123456789abcdef0123456789abcdef",):
                            e("v2ray/mtproto-secret-weak", spath)
            if protocol == "shadowsocks":
                methods = [settings.get("method")]
                methods += [srv.get("method") for srv in
                            _dicts(settings.get("servers"))]
                methods += [c.get("method") for c in
                            _dicts(settings.get("clients"))]
                if any(isinstance(m, str)
                       and m.strip().lower() in SS2022_KEY_BYTES
                       for m in methods):
                    e("v2ray/ss2022-method-unsupported",
                      f"{path}.settings.method")
            if protocol == "vmess":
                for upath, user in _vmess_users(node):
                    full = f"{path}.{upath}"
                    alter = user.get("alterId")
                    if alter is not None:
                        if not _is_int(alter) or alter < 0:
                            e("v2ray/alter-id-invalid", f"{full}.alterId")
                        elif alter > 0:
                            e("v2ray/alter-id-nonzero", f"{full}.alterId",
                              str(alter))
                    security = user.get("security")
                    if security is not None:
                        lowered = str(security).strip().lower()
                        if lowered not in _VMESS_SECURITY:
                            e("v2ray/vmess-security-unknown",
                              f"{full}.security", str(security)[:40])
                        elif lowered == "none" \
                                and str(stream.get("security", "")
                                        ).lower() not in ("tls", "reality"):
                            e("v2ray/vmess-security-none", f"{full}.security")
            if protocol == "vless":
                if path.startswith("inbound"):
                    decryption = settings.get("decryption")
                    if decryption is None:
                        e("v2ray/vless-decryption-missing",
                          f"{path}.settings")
                    elif str(decryption).strip().lower() != "none":
                        e("v2ray/vless-decryption-not-none",
                          f"{path}.settings.decryption")
                for upath, user in _vmess_users(node):
                    flow = str(user.get("flow", "")).lower()
                    if flow.startswith("xtls"):
                        e("v2ray/flow-xray-only", f"{path}.{upath}.flow",
                          flow)
                for i, client in enumerate(_dicts(settings.get("clients"))):
                    flow = str(client.get("flow", "")).lower()
                    if flow.startswith("xtls"):
                        e("v2ray/flow-xray-only",
                          f"{path}.settings.clients[{i}].flow", flow)
            if str(stream.get("security", "")).lower() == "reality" \
                    or "realitySettings" in stream:
                e("v2ray/reality-xray-only", f"{path}.streamSettings")
            network = str(stream.get("network", "")).lower()
            if network == "httpupgrade":
                e("v2ray/httpupgrade-xray-only",
                  f"{path}.streamSettings.network", network)
            if network in ("xhttp", "splithttp"):
                e("v2ray/xhttp-xray-only",
                  f"{path}.streamSettings.network", network)
            if network == "quic" or "quicSettings" in stream:
                filter_paths.add(("xray/stream-network-unknown",
                                  f"{path}.streamSettings.network"))
                filter_paths.add(("xray/stream-network-removed",
                                  f"{path}.streamSettings"))
                filter_paths.add(("xray/unknown-field-stream",
                                  f"{path}.streamSettings.quicSettings"))
                e("v2ray/quic-transport-deprecated",
                  f"{path}.streamSettings.network")
                quic = stream.get("quicSettings") \
                    if isinstance(stream.get("quicSettings"), dict) else {}
                qsecurity = str(quic.get("security", "")).lower()
                if qsecurity in ("", "none"):
                    e("v2ray/quic-security-none",
                      f"{path}.streamSettings.quicSettings")
                elif not quic.get("key"):
                    e("v2ray/quic-key-missing",
                      f"{path}.streamSettings.quicSettings")
    except Exception as exc:  # noqa: BLE001 - crash-proofing boundary
        findings = _finish(e.rows)
        findings.append(Finding(
            Severity.ERROR, "config/check-failed",
            f"Part of this config could not be checked "
            f"({type(exc).__name__}); that section was skipped.", "",
            "Validate with `v2ray test`; please report this as a "
            "ai-proxy-doctor bug."))
        shared = []
    else:
        findings = _finish(e.rows)
        shared = []
        for f in audit_xray(cfg):
            if f.code in _SUPERSEDED \
                    or (f.code, f.path) in filter_paths:
                continue
            if f.code in _V2RAY_SILENTLY_IGNORED \
                    and f.severity is Severity.ERROR:
                # Measured V2Ray 5.53.0: loads, value ignored.  The
                # Xray engine keeps the error (Xray rejects these).
                f = Finding(Severity.WARN, f.code, f.message, f.path,
                            f.hint, f.title, f.example, f.detail,
                            f.params, f.evidence_grade)
            shared.append(f)
    seen = {(f.code, f.path) for f in findings}
    merged = findings + [f for f in shared
                         if (f.code, f.path) not in seen]
    order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    return _enrich(sorted(merged,
                          key=lambda f: (order[f.severity], f.code, f.path,
                                         f.message)))
