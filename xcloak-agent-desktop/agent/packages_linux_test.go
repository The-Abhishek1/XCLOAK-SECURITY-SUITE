package agent

import (
	"os/exec"
	"testing"
)

func TestDpkgInventoryOnlyIncludesInstalledPackages(t *testing.T) {
	out := "config-files\tremoved\t1.0\tamd64\tremoved-source\t1.0\ninstalled\tfixture\t2.1+b1\tamd64\tfixture-source\t2.1\ninstalled\tfixture\t2.1+b1\ti386\tfixture-source\t2.1\nunpacked\tpending\t3.0\tall\tpending\t3.0\n"
	items, err := parsePackageRows(out, "dpkg")
	if err != nil || len(items) != 2 || items[0].PackageName != "fixture" ||
		items[0].Architecture != "amd64" || items[1].Architecture != "i386" ||
		items[0].SourcePackage != "fixture-source" || items[0].SourceVersion != "2.1" {
		t.Fatalf("incorrect Debian package inventory: %+v, %v", items, err)
	}
	if items, err := parsePackageRows(out+"installed\ttruncated\n", "dpkg"); err == nil || items != nil {
		t.Fatal("a malformed dpkg row was accepted as a complete source inventory")
	}
}

func TestNativeDpkgRead(t *testing.T) {
	if _, err := exec.LookPath("dpkg-query"); err != nil {
		t.Skip("dpkg-query is not installed")
	}
	items, err := collectDpkg()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.PackageName == "" || item.Version == "" || item.Architecture == "" || item.SourcePackage == "" || item.SourceVersion == "" {
			t.Fatal("native dpkg returned an incomplete installed package")
		}
	}
}

func TestPackageFormatsRetainArchitectureAndEpoch(t *testing.T) {
	items, err := parsePackageRows("fixture\t3\t2.1-4\tx86_64\n", "rpm")
	if err != nil || len(items) != 1 || items[0].Version != "3:2.1-4" || items[0].Architecture != "x86_64" {
		t.Fatalf("incorrect RPM package inventory: %+v, %v", items, err)
	}
	items, err = parsePackageRows("org.fixture.App\t\tx86_64\n", "flatpak")
	if err != nil || len(items) != 1 || items[0].Version != "" || items[0].Architecture != "x86_64" {
		t.Fatalf("incorrect Flatpak package inventory: %+v, %v", items, err)
	}
}
