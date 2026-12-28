package monitors

import "testing"

func TestIsDNSWhitelisted(t *testing.T) {
	whitelisted := []string{
		"something._tcp.local.",
		"host._udp.local",
		"printer.local.",
		"1.2.0.192.in-addr.arpa.",
		"example.com.arpa.",
		"wpad.corp.example.",
		"_ldap._tcp.example.com.",
		"_kerberos.example.com.",
		"MYHOST.LOCAL.",
	}
	for _, name := range whitelisted {
		if !isDNSWhitelisted(name) {
			t.Errorf("expected %q to be whitelisted", name)
		}
	}

	notWhitelisted := []string{
		"example.com.",
		"evil.example.org",
		"averylongsubdomain.attacker.net.",
		"_dmarc-not-really.example.com",
		"local.example.com",
	}
	for _, name := range notWhitelisted {
		if isDNSWhitelisted(name) {
			t.Errorf("expected %q NOT to be whitelisted", name)
		}
	}
}
