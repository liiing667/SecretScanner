package jobs

import "testing"

func TestWithinRoot(t *testing.T) {
	cases := []struct {
		name   string
		root   string
		target string
		want   bool
	}{
		{name: "root itself", root: "/run", target: "/run", want: true},
		{name: "nested file", root: "/run", target: "/run/secrets/app.token", want: true},
		{name: "sibling with shared prefix is outside", root: "/run", target: "/runbackups/app.token", want: false},
		{name: "sibling mount root is outside", root: "/fenced/mnt/host", target: "/fenced/mnt/host-backup/etc/credentials", want: false},
		{name: "host mount contents are inside", root: "/fenced/mnt/host", target: "/fenced/mnt/host/etc/aws/credentials", want: true},
		{name: "string in the middle does not match", root: "/run", target: "/var/run/app.token", want: false},
		{name: "unclean nested path", root: "/run", target: "/run/./secrets/../app.token", want: true},
		{name: "root filesystem", root: "/", target: "/etc/passwd", want: true},
		{name: "empty input", root: "/run", target: "", want: false},
		{name: "empty root", root: "", target: "/run/app", want: false},
		{name: "relative style inputs are normalized", root: "run", target: "run/app.token", want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := WithinRoot(tc.root, tc.target); got != tc.want {
				t.Fatalf("WithinRoot(%q, %q) = %v, want %v", tc.root, tc.target, got, tc.want)
			}
		})
	}
}

func TestRelativeToRoot(t *testing.T) {
	cases := []struct {
		name   string
		root   string
		target string
		want   string
	}{
		{
			name:   "host mount prefix removed on boundary",
			root:   "/fenced/mnt/host",
			target: "/fenced/mnt/host/etc/aws/credentials",
			want:   "/etc/aws/credentials",
		},
		{
			name:   "root maps to slash",
			root:   "/fenced/mnt/host",
			target: "/fenced/mnt/host",
			want:   "/",
		},
		{
			name:   "similarly named backup mount keeps its full path",
			root:   "/fenced/mnt/host",
			target: "/fenced/mnt/host-backup/etc/credentials",
			want:   "/fenced/mnt/host-backup/etc/credentials",
		},
		{
			name:   "unrelated path is preserved",
			root:   "/run",
			target: "/var/run/app.pid",
			want:   "/var/run/app.pid",
		},
		{
			name:   "protected runtime contents become relative",
			root:   "/run",
			target: "/run/secrets/kubernetes.io/serviceaccount/token",
			want:   "/secrets/kubernetes.io/serviceaccount/token",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RelativeToRoot(tc.root, tc.target); got != tc.want {
				t.Fatalf("RelativeToRoot(%q, %q) = %q, want %q", tc.root, tc.target, got, tc.want)
			}
		})
	}
}

func TestPathExcluded(t *testing.T) {
	exclusions := []string{"/run", "/var/lib/docker", "/fenced/mnt/host/protected"}

	cases := []struct {
		name   string
		target string
		want   bool
	}{
		{name: "excluded root itself", target: "/run", want: true},
		{name: "file below excluded root", target: "/run/secrets/token", want: true},
		{name: "similarly named backup dir is scanned", target: "/run-backup/app.conf", want: false},
		{name: "exclusion string in middle does not count", target: "/snap/run/start.sh", want: false},
		{name: "docker dir excluded", target: "/var/lib/docker/overlay2/layer", want: true},
		{name: "sibling of docker dir is scanned", target: "/var/lib/docker-events/log", want: false},
		{name: "protected runtime dir excluded on its mount", target: "/fenced/mnt/host/protected/credentials", want: true},
		{name: "backup mount not covered by host exclusion", target: "/fenced/mnt/host-backup/protected/credentials", want: false},
		{name: "ordinary path is scanned", target: "/etc/ssh/sshd_config", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PathExcluded(tc.target, exclusions); got != tc.want {
				t.Fatalf("PathExcluded(%q, %v) = %v, want %v", tc.target, exclusions, got, tc.want)
			}
		})
	}
}

func TestSanitizeFullFilenameHonorsMountBoundary(t *testing.T) {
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
			name: "similarly named backup mount is preserved",
			path: "/fenced/mnt/host-backup/etc/credentials",
			want: "/fenced/mnt/host-backup/etc/credentials",
		},
		{
			name: "mount string in the middle is preserved",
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

func TestSanitizeFullFilenameInServerlessMode(t *testing.T) {
	old := SecretScanDir
	SecretScanDir = "/"
	t.Cleanup(func() { SecretScanDir = old })

	path := "/fenced/mnt/host/etc/aws/credentials"
	if got := SanitizeFullFilename(path); got != path {
		t.Fatalf("SanitizeFullFilename(%q) = %q, want the path unchanged", path, got)
	}
}
