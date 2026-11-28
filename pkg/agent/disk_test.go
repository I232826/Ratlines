package agent

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestDiskSpace(t *testing.T) {
	dir := t.TempDir()
	free, total, ok := DiskSpace(filepath.Join(dir, "storage", "not-yet"))
	if !ok || total <= 0 || free < 0 || free > total {
		t.Fatalf("disk space of a folder not made yet: free %d total %d ok %v", free, total, ok)
	}
}

// An offer can't be bigger than the disk's free space and what's kept.
func TestStorageOfferFitsTheDisk(t *testing.T) {
	o := &Offers{}
	o.Disk = func() (int64, int64, bool) { return 10 << 30, 100 << 30, true }
	o.StorageUsed = func() int64 { return 5 << 30 }
	if err := o.checkStorage(&StorageOffer{GB: 16}); !errors.Is(err, ErrBadOffer) {
		t.Fatalf("16 GB on 10 free + 5 kept: %v", err)
	}
	if err := o.checkStorage(&StorageOffer{GB: 15}); err != nil {
		t.Fatalf("15 GB fits: %v", err)
	}
}
