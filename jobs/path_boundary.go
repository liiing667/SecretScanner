package jobs

import "path"

// WithinRoot reports whether target is located at root or inside the root
// directory tree. The comparison is performed on clean, slash-separated
// paths and only succeeds on a real directory boundary: a sibling directory
// whose name merely starts with root (for example root "/run" and target
// "/runbackups") must never be treated as part of root.
func WithinRoot(root, target string) bool {
	if root == "" || target == "" {
		return false
	}

	cleanRoot := path.Clean("/" + root)
	cleanTarget := path.Clean("/" + target)

	if cleanTarget == cleanRoot {
		return true
	}
	if cleanRoot == "/" {
		// Every absolute path lives below the filesystem root; the
		// separator-prefix check below does not apply to "/" itself.
		return len(cleanTarget) > 1
	}

	// path.Join removes a trailing separator, so compare against the
	// boundary-prefixed form rather than a bare string prefix.
	return len(cleanTarget) > len(cleanRoot) &&
		cleanTarget[:len(cleanRoot)] == cleanRoot &&
		cleanTarget[len(cleanRoot)] == '/'
}

// RelativeToRoot returns the path of target relative to root when target is
// inside root. The returned path always starts with "/"; root itself maps to
// "/". If target is outside root (including a sibling with a name that starts
// with the same string), target is returned unchanged so that hits keep their
// real, fully qualified location.
func RelativeToRoot(root, target string) string {
	if !WithinRoot(root, target) {
		return target
	}

	cleanRoot := path.Clean("/" + root)
	cleanTarget := path.Clean("/" + target)

	rel := cleanTarget[len(cleanRoot):]
	if rel == "" {
		return "/"
	}
	return rel
}

// PathExcluded reports whether target is excluded because it is located at or
// below one of the configured exclusion roots. Every exclusion is matched on
// its own directory boundary, so an exclusion such as "/run" never reaches a
// sibling like "/run-backup" and a path that happens to contain the exclusion
// string in the middle is left untouched.
func PathExcluded(target string, excludeRoots []string) bool {
	for _, excludeRoot := range excludeRoots {
		if WithinRoot(excludeRoot, target) {
			return true
		}
	}
	return false
}
