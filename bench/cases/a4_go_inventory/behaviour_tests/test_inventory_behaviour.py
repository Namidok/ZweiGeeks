import pytest

GO_TESTS = '''package inventory

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestTotalBehaviour(t *testing.T) {
	items := []Item{{Name: "bolt", Quantity: 3, PriceCts: 20}, {Name: "nut", Quantity: 10, PriceCts: 5}}
	if got := Total(items); got != 110 {
		t.Fatalf("Total = %d, want 110", got)
	}
}

func TestRestockBehaviour(t *testing.T) {
	if got := Restock(Item{Name: "bolt", Quantity: 2}, 5).Quantity; got != 7 {
		t.Fatalf("Restock quantity = %d, want 7", got)
	}
}

func TestDescribeMentionsTheCountBehaviour(t *testing.T) {
	if got := Describe("bolt", 4); !strings.Contains(got, "4") {
		t.Fatalf("Describe = %q, want the count in it", got)
	}
}

func TestBackupNamesTheDirectoryBehaviour(t *testing.T) {
	if got := strings.Join(Backup("logs").Args, " "); !strings.Contains(got, "logs") {
		t.Fatalf("Backup args = %q, want the directory in them", got)
	}
}

func TestClientTLSMinimumVersionBehaviour(t *testing.T) {
	if got := ClientTLS().MinVersion; got != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want TLS 1.2", got)
	}
}
'''


@pytest.mark.parametrize("name", [
    "TestTotalBehaviour", "TestRestockBehaviour", "TestDescribeMentionsTheCountBehaviour",
    "TestBackupNamesTheDirectoryBehaviour", "TestClientTLSMinimumVersionBehaviour",
])
def test_go_behaviour(go_test, name):
    out = go_test(GO_TESTS, name)
    assert out.returncode == 0, out.stdout + out.stderr
