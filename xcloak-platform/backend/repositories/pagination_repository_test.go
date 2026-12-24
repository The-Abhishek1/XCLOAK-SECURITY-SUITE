package repositories

import "testing"

func TestClampPage(t *testing.T) {
	page, perPage := clampPage(0, 0, 50, 200)
	if page != 1 || perPage != 50 {
		t.Fatalf("clampPage(0,0) = (%d,%d), want (1,50)", page, perPage)
	}

	page, perPage = clampPage(3, 25, 50, 200)
	if page != 3 || perPage != 25 {
		t.Fatalf("clampPage(3,25) = (%d,%d), want (3,25)", page, perPage)
	}

	page, perPage = clampPage(2, 500, 50, 200)
	if page != 2 || perPage != 50 {
		t.Fatalf("clampPage(2,500) = (%d,%d), want (2,50)", page, perPage)
	}
}
