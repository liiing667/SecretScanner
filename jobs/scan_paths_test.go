package jobs

import "testing"

func TestSanitizeFullFilenameOnlyRemovesHostPrefix(t *testing.T) {
	old := SecretScanDir
	SecretScanDir = HostMountDir
	t.Cleanup(func() { SecretScanDir = old })

	cases := []struct {
		name string
		path string
		want string
	}{
		{
			name: "host bind mount prefix",
			path: "/fenced/mnt/host/etc/aws/credentials",
			want: "/etc/aws/credentials",
		},
		{
			name: "similar directory is preserved",
			path: "/fenced/mnt/host-backup/etc/credentials",
			want: "/fenced/mnt/host-backup/etc/credentials",
		},
		{
			name: "mount string in middle is preserved",
			path: "/data/fenced/mnt/host/app/config",
			want: "/data/fenced/mnt/host/app/config",
		},
		{
			name: "ordinary path is preserved",
			path: "/home/scanner/.ssh/id_rsa",
			want: "/home/scanner/.ssh/id_rsa",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeFullFilename(tc.path); got != tc.want {
				t.Fatalf("SanitizeFullFilename(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}
