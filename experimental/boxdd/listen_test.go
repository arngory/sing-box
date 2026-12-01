package boxdd

import "testing"

// niko: development mode (--listen) listens on this machine's loopback alone
func TestValidateListenAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:9090", "[::1]:9090", "127.0.0.1:0", "127.0.0.1:65535"} {
		if err := validateListenAddress(address); err != nil {
			t.Errorf("%s refused: %v", address, err)
		}
	}
	for _, address := range []string{
		"0.0.0.0:9090", ":9090", "[::]:9090", "localhost:9090", "127.0.0.2:9090", "192.0.2.1:9090",
		"[::ffff:127.0.0.1]:9090", "127.0.0.1", "127.0.0.1:", "127.0.0.1:65536", "127.0.0.1:-1", "127.0.0.1:+80",
		"127.0.0.1:http", "[fe80::1%lo]:9090", "",
	} {
		if err := validateListenAddress(address); err == nil {
			t.Errorf("%q taken", address)
		}
	}
}
