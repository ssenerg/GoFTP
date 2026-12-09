package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fdPath returns the current path of an open file as the kernel sees it:
// spelled as it is stored, also where the file system ignores case or
// Unicode normalization in names, which rules do not.
func fdPath(f *os.File) (string, bool) {
	conn, err := f.SyscallConn()
	if err != nil {
		return "", false
	}
	buf := make([]byte, unix.PathMax)
	var errno syscall.Errno
	if err := conn.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_FCNTL, fd, unix.F_GETPATH, uintptr(unsafe.Pointer(&buf[0])))
	}); err != nil || errno != 0 {
		return "", false
	}
	n := bytes.IndexByte(buf, 0)
	if n <= 0 {
		return "", false
	}
	return string(buf[:n]), true
}

// pathByOpening is whether resolve opens an entry to learn its path: here
// a name may be spelled otherwise than it is stored.
const pathByOpening = true

// storedName returns the entry name of dir, a single name, spelled as it is
// stored: a symlink's own name, not its target's.
func storedName(dir *os.Root, name string) (string, bool) {
	if strings.ContainsRune(name, '/') {
		return "", false
	}
	d, err := dir.Open(".")
	if err != nil {
		return "", false
	}
	defer d.Close()
	conn, err := d.SyscallConn()
	if err != nil {
		return "", false
	}
	fd, oerr := -1, error(nil)
	if err := conn.Control(func(dfd uintptr) {
		fd, oerr = unix.Openat(int(dfd), name, unix.O_EVTONLY|unix.O_SYMLINK|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	}); err != nil || oerr != nil {
		return "", false
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	p, ok := fdPath(f)
	return filepath.Base(p), ok
}

// pcCaseSensitive asks pathconf whether a file system tells names apart by
// case (_PC_CASE_SENSITIVE).
const pcCaseSensitive = 11

// otherSpellings reports whether the entry open as f may be found in other
// spellings than rules can follow: on a FAT, NTFS or SMB disk, which may
// also find it by a short name or as a server likes, or, unless rules fold
// names anyway (folds), on one that ignores case.
func otherSpellings(_ *os.Root, _ string, f *os.File, folds bool) bool {
	conn, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var (
		st         unix.Statfs_t
		sensitive  int
		serr, perr error
	)
	if err := conn.Control(func(fd uintptr) {
		serr = unix.Fstatfs(int(fd), &st)
		sensitive, perr = unix.Fpathconf(int(fd), pcCaseSensitive)
	}); err != nil || serr != nil {
		return false
	}
	switch unix.ByteSliceToString(st.Fstypename[:]) {
	case "msdos", "ntfs", "smbfs":
		return true
	}
	return !folds && perr == nil && sensitive == 0
}
