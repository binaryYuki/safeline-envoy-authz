package authz

import "testing"

func TestClientIPFromXFF(t *testing.T) {
	cases := []struct {
		name string
		xff  string
		hops int
		want string
		ok   bool
	}{
		{"via cdn, one trusted hop", "203.0.113.7, 198.51.100.1", 1, "203.0.113.7", true},
		{"spoofed entries on the left are ignored", "1.1.1.1, 203.0.113.7, 198.51.100.1", 1, "203.0.113.7", true},
		{"direct to origin has too few entries", "203.0.113.7", 1, "", false},
		{"no trusted hops takes the last entry", "203.0.113.7, 198.51.100.1", 0, "198.51.100.1", true},
		{"two trusted hops", "203.0.113.7, 198.51.100.1, 198.51.100.2", 2, "203.0.113.7", true},
		{"exactly hops entries is not enough", "198.51.100.1, 198.51.100.2", 2, "", false},
		{"empty header", "", 1, "", false},
		{"negative hops", "203.0.113.7", -1, "", false},
		{"no spaces", "203.0.113.7,198.51.100.1", 1, "203.0.113.7", true},
		{"extra whitespace", "  203.0.113.7  ,  198.51.100.1 ", 1, "203.0.113.7", true},
		{"ipv6", "2001:db8::1, 198.51.100.1", 1, "2001:db8::1", true},
		{"ipv4 with port", "203.0.113.7:4711, 198.51.100.1", 1, "203.0.113.7", true},
		{"bracketed ipv6 with port", "[2001:db8::1]:4711, 198.51.100.1", 1, "2001:db8::1", true},
		{"bracketed ipv6", "[2001:db8::1], 198.51.100.1", 1, "2001:db8::1", true},
		{"ipv4-mapped ipv6 is unmapped", "::ffff:203.0.113.7, 198.51.100.1", 1, "203.0.113.7", true},
		{"zone is dropped", "fe80::1%eth0, 198.51.100.1", 1, "fe80::1", true},
		{"garbage entry", "not-an-ip, 198.51.100.1", 1, "", false},
		{"empty selected entry", ", 198.51.100.1", 1, "", false},
		{"newline injection is rejected", "203.0.113.7\nUUID:x, 198.51.100.1", 1, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := clientIPFromXFF(tc.xff, tc.hops)
			if got != tc.want || ok != tc.ok {
				t.Errorf("clientIPFromXFF(%q, %d) = (%q, %v), want (%q, %v)", tc.xff, tc.hops, got, ok, tc.want, tc.ok)
			}
		})
	}
}
