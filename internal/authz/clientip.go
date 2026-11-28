package authz

import (
	"net/netip"
	"strings"
)

// clientIPFromXFF 返回 x-forwarded-for 里从右往左第 trustedHops+1 个条目。
//
// 最右边的 trustedHops 个条目是可信代理（CDN 等）追加的，再往左一个就是
// 可信代理看到的真实客户端。条目数不够，或者选中的条目不是合法 IP 时返回 false，
// 调用方应退回到连接的对端地址。
func clientIPFromXFF(xff string, trustedHops int) (string, bool) {
	if xff == "" || trustedHops < 0 {
		return "", false
	}
	entries := strings.Split(xff, ",")
	idx := len(entries) - 1 - trustedHops
	if idx < 0 {
		return "", false
	}
	return normalizeIP(entries[idx])
}

// normalizeIP 把 "1.2.3.4"、"1.2.3.4:80"、"::1"、"[::1]"、"[::1]:80" 这些写法
// 统一成不带端口的 IP 字符串。返回值只可能包含 IP 字符，可以安全地写进 T1K 的 Extra 段。
func normalizeIP(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return formatAddr(addr), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return formatAddr(ap.Addr()), true
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		if addr, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil {
			return formatAddr(addr), true
		}
	}
	return "", false
}

func formatAddr(addr netip.Addr) string {
	return addr.Unmap().WithZone("").String()
}
