package monitors

import "testing"

func TestParseUdevAddEvent(t *testing.T) {
	cases := []struct {
		name     string
		line     string
		wantPath string
		wantOK   bool
	}{
		{
			name:     "usb device add",
			line:     "KERNEL[1234.5678] add      /devices/pci0000:00/0000:00:14.0/usb1/1-3 (usb)",
			wantPath: "/devices/pci0000:00/0000:00:14.0/usb1/1-3",
			wantOK:   true,
		},
		{
			name:   "usb interface add is ignored",
			line:   "KERNEL[1234.5678] add      /devices/pci0000:00/0000:00:14.0/usb1/1-3/1-3:1.0 (usb)",
			wantOK: false,
		},
		{
			name:   "remove event is ignored",
			line:   "KERNEL[1234.5678] remove   /devices/pci0000:00/0000:00:14.0/usb1/1-3 (usb)",
			wantOK: false,
		},
		{
			name:   "non usb subsystem is ignored",
			line:   "KERNEL[1234.5678] add      /devices/pci0000:00/0000:00:1f.2/ata1/host0 (scsi)",
			wantOK: false,
		},
		{
			name:   "short line is ignored",
			line:   "add /usb",
			wantOK: false,
		},
		{
			name:   "empty line is ignored",
			line:   "",
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, ok := parseUdevAddEvent(tc.line)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if path != tc.wantPath {
				t.Fatalf("path = %q, want %q", path, tc.wantPath)
			}
		})
	}
}
