package app

import "testing"

// A row held by one institution, or by none, is charged in full; a row held by
// several is charged in equal parts rounded up, so what is taken off equals
// what was added.
func TestAnInstitutionShareOfARow(t *testing.T) {
	for _, c := range []struct{ size, n, want int }{
		{10, 0, 10},
		{10, 1, 10},
		{10, 2, 5},
		{11, 2, 6},
		{10, 3, 4},
	} {
		if got := idpShareOf(c.size, c.n); got != c.want {
			t.Errorf("idpShareOf(%d, %d) = %d, want %d", c.size, c.n, got, c.want)
		}
	}
}
