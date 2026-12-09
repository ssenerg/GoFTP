package server

import (
	"os"
	"path"
	"strconv"

	"golang.org/x/sys/unix"
)

// fdPath returns the current path of an open file as the kernel sees it.
func fdPath(f *os.File) (string, bool) {
	conn, err := f.SyscallConn()
	if err != nil {
		return "", false
	}
	var (
		p    string
		rerr error
	)
	if err := conn.Control(func(fd uintptr) {
		p, rerr = os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(fd), 10))
	}); err != nil || rerr != nil {
		return "", false
	}
	return p, true
}

// pathByOpening is whether resolve opens an entry to learn its path.
const pathByOpening = false

// storedName would return the entry name of dir spelled as it is stored,
// which /proc does not tell where that is not as it was asked for.
func storedName(*os.Root, string) (string, bool) { return "", false }

// casefoldFlag marks a folder that ignores case in names (chattr +F).
const casefoldFlag = 0x40000000 // FS_CASEFOLD_FL

// otherSpellings reports whether the entry rel of root, open as f, may be
// found in other spellings than it is stored in, which /proc does not tell
// (see fdPath): on a FAT, exFAT, NTFS, SMB, HFS+ or ISO 9660 disk, which
// find names in any case, by their short names, or as a server likes; or,
// unless rules fold names anyway (folds), if it is or is in a folder that
// ignores case.
// shortcut: of the folders on the way, only the one it is in is checked
// for ignoring case, as folders made in such a folder do too; a folder
// moved into one is missed, and so is case-insensitive ZFS. Check every
// folder on the way, and ZFS's casesensitivity, if that matters.
func otherSpellings(root *os.Root, rel string, f *os.File, folds bool) bool {
	var st unix.Statfs_t
	if control(f, func(fd int) error { return unix.Fstatfs(fd, &st) }) != nil {
		return false
	}
	switch uint32(st.Type) {
	case unix.MSDOS_SUPER_MAGIC, unix.EXFAT_SUPER_MAGIC, 0x5346544e /* ntfs */, 0x7366746e /* ntfs3 */, 0x482b, /* hfsplus */
		unix.ISOFS_SUPER_MAGIC, unix.CIFS_SUPER_MAGIC, unix.SMB2_SUPER_MAGIC, unix.SMB_SUPER_MAGIC:
		return true
	case unix.EXT4_SUPER_MAGIC, unix.F2FS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.BCACHEFS_SUPER_MAGIC:
		if folds {
			return false
		}
		if info, err := f.Stat(); err == nil && info.IsDir() && casefolded(f) {
			return true
		}
		parent, err := root.Open(path.Dir(rel))
		if err != nil {
			return false
		}
		defer parent.Close()
		return casefolded(parent)
	}
	return false
}

// casefolded reports whether the folder dir ignores case in names.
func casefolded(dir *os.File) bool {
	var flags uint32
	err := control(dir, func(fd int) (err error) {
		flags, err = unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS)
		return err
	})
	return err == nil && flags&casefoldFlag != 0
}

// control runs do with the descriptor of f.
func control(f *os.File, do func(fd int) error) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var doErr error
	if err := conn.Control(func(fd uintptr) { doErr = do(int(fd)) }); err != nil {
		return err
	}
	return doErr
}
