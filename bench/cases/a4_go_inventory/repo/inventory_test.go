package inventory

import "testing"

func TestTotal(t *testing.T) {
	items := []Item{{Name: "bolt", Quantity: 3, PriceCts: 20}, {Name: "nut", Quantity: 10, PriceCts: 5}}
	if got := Total(items); got != 110 {
		t.Fatalf("Total = %d, want 110", got)
	}
}
