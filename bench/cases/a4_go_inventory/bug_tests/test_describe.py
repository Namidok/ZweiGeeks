GO_TEST = '''package inventory

import "testing"

func TestDescribeFormatsTheName(t *testing.T) {
	if got := Describe("bolt", 3); got != "bolt: 3 items" {
		t.Fatalf("Describe = %q, want %q", got, "bolt: 3 items")
	}
}
'''


def test_describe_formats_the_name(go_test):
    out = go_test(GO_TEST, "TestDescribeFormatsTheName")
    assert out.returncode == 0, out.stdout + out.stderr
