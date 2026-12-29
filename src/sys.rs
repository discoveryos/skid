//! sys.rs — raw OS bindings and zero-dependency system primitives.
//!
//! Everything here talks to the kernel directly through `extern "C"` /
//! `extern "system"` declarations (no libc crate, no winapi, no fs2, no
//! reflink-copy, no memmap2):
//!
//! * `Mmap`        — PROT_READ / MAP_PRIVATE mapping of the binary index
//! * `FileLock`    — RAII flock() / LockFileEx() advisory locks
//! * `reflink_or_hardlink` — FICLONE / clonefile / FSCTL_DUPLICATE_EXTENTS
//!   with a hardlink fallback, used by the CAS materializer
//! * `epoll_*`     — Linux readiness API used by net.rs's event loop
//! * `term_width`  — TIOCGWINSZ for the progress renderer

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

// ---------------------------------------------------------------------------
// Raw externs
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod raw {
    use std::ffi::c_void;

    extern "C" {
        pub fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            off: i64,
        ) -> *mut c_void;
        pub fn munmap(addr: *mut c_void, len: usize) -> i32;
        pub fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        pub fn flock(fd: i32, op: i32) -> i32;
        pub fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;

        // epoll (Linux readiness API)
        pub fn epoll_create1(flags: i32) -> i32;
        pub fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
        pub fn epoll_wait(
            epfd: i32,
            events: *mut EpollEvent,
            maxevents: i32,
            timeout_ms: i32,
        ) -> i32;
        pub fn close(fd: i32) -> i32;
    }

    /// NOTE: the kernel's `struct epoll_event` is `__attribute__((packed))`
    /// on x86_64 (and aarch64), so it must be `repr(C, packed)`.
    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    pub struct EpollEvent {
        pub events: u32,
        pub data: u64,
    }

    pub const PROT_READ: i32 = 1;
    pub const MAP_PRIVATE: i32 = 0x02;
    pub const MAP_FAILED: isize = -1;

    pub const LOCK_SH: i32 = 1;
    pub const LOCK_EX: i32 = 2;
    pub const LOCK_NB: i32 = 4;
    pub const LOCK_UN: i32 = 8;

    pub const EPOLLIN: u32 = 0x001;
    pub const EPOLLOUT: u32 = 0x004;
    pub const EPOLLERR: u32 = 0x008;
    pub const EPOLLHUP: u32 = 0x010;
    pub const EPOLLRDHUP: u32 = 0x2000;
    pub const EPOLLET: u32 = 1 << 31;

    pub const EPOLL_CTL_ADD: i32 = 1;
    pub const EPOLL_CTL_DEL: i32 = 2;
    pub const EPOLL_CTL_MOD: i32 = 3;

    pub const EAGAIN: i32 = 11;
    pub const EWOULDBLOCK: i32 = 11;
    pub const EINPROGRESS: i32 = 115;
    pub const EINTR: i32 = 4;

    /// Linux `ioctl(dst, FICLONE, src)` — copy-on-write clone of src into dst.
    pub const FICLONE: std::ffi::c_ulong = 0x4004_9409;

    /// Linux `struct winsize` for TIOCGWINSZ.
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct Winsize {
        pub ws_row: u16,
        pub ws_col: u16,
        pub ws_xpixel: u16,
        pub ws_ypixel: u16,
    }

    pub const TIOCGWINSZ: std::ffi::c_ulong = 0x5413;
}

#[cfg(target_os = "macos")]
pub mod raw {
    use std::ffi::c_void;

    extern "C" {
        pub fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            off: i64,
        ) -> *mut c_void;
        pub fn munmap(addr: *mut c_void, len: usize) -> i32;
        pub fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        pub fn flock(fd: i32, op: i32) -> i32;
        pub fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;

        /// APFS copy-on-write clone (instant, CoW, zero extra space).
        pub fn clonefile(src: *const i8, dst: *const i8, flags: u32) -> i32;

        pub fn kqueue() -> i32;
        pub fn kevent(
            kq: i32,
            changelist: *const Kevent,
            nchanges: i32,
            eventlist: *mut Kevent,
            nevents: i32,
            timeout: *const Timespec,
        ) -> i32;
        pub fn close(fd: i32) -> i32;
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Kevent {
        pub ident: usize,
        pub filter: i16,
        pub flags: u16,
        pub fflags: u32,
        pub data: isize,
        pub udata: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Timespec {
        pub tv_sec: i64,
        pub tv_nsec: i64,
    }

    pub const EVFILT_READ: i16 = -1;
    pub const EVFILT_WRITE: i16 = -2;
    pub const EV_ADD: u16 = 0x0001;
    pub const EV_CLEAR: u16 = 0x0020;
    pub const EV_EOF: u16 = 0x8000;

    pub const PROT_READ: i32 = 1;
    pub const MAP_PRIVATE: i32 = 0x02;
    pub const MAP_FAILED: isize = -1;

    pub const LOCK_SH: i32 = 1;
    pub const LOCK_EX: i32 = 2;
    pub const LOCK_NB: i32 = 4;
    pub const LOCK_UN: i32 = 8;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct Winsize {
        pub ws_row: u16,
        pub ws_col: u16,
        pub ws_xpixel: u16,
        pub ws_ypixel: u16,
    }

    pub const TIOCGWINSZ: std::ffi::c_ulong = 0x4008_7468;
}

#[cfg(windows)]
pub mod raw {
    use std::ffi::c_void;

    extern "system" {
        pub fn CreateFileMappingW(
            hfile: *mut c_void,
            lpattributes: *mut c_void,
            protect: u32,
            maxsizehigh: u32,
            maxsizelow: u32,
            name: *const u16,
        ) -> *mut c_void;
        pub fn MapViewOfFile(
            hmappingobject: *mut c_void,
            desiredaccess: u32,
            fileoffsethigh: u32,
            fileoffsetlow: u32,
            numberofbytestomap: usize,
        ) -> *mut c_void;
        pub fn UnmapViewOfFile(lpbaseaddress: *mut c_void) -> i32;
        pub fn CloseHandle(hobject: *mut c_void) -> i32;
        pub fn LockFileEx(
            hfile: *mut c_void,
            flags: u32,
            reserved: u32,
            lockcountlow: u32,
            lockcounthigh: u32,
            overlapped: *mut c_void,
        ) -> i32;
        pub fn UnlockFileEx(
            hfile: *mut c_void,
            reserved: u32,
            lockcountlow: u32,
            lockcounthigh: u32,
            overlapped: *mut c_void,
        ) -> i32;
        pub fn DeviceIoControl(
            hdevice: *mut c_void,
            iocode: u32,
            inbuffer: *const c_void,
            inbuffersize: u32,
            outbuffer: *mut c_void,
            outbuffersize: u32,
            bytesreturned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        pub fn GetFileInformationByHandle(
            hfile: *mut c_void,
            lpfileinformation: *mut ByHandleFileInformation,
        ) -> i32;
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct ByHandleFileInformation {
        pub dwfileattributes: u32,
        pub ftcreationtime: u64,
        pub ftlastaccesstime: u64,
        pub ftlastwritetime: u32,
        pub dwvolumeserialnumber: u32,
        pub nfilesizelink: u32,
        pub nfilesizehigh: u32,
        pub nnumberoflinks: u32,
        pub nfileindexlow: u32,
        pub nfileindexhigh: u32,
    }

    pub const PAGE_READONLY: u32 = 0x02;
    pub const FILE_MAP_READ: u32 = 0x0004;
    pub const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0002;
    pub const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0001;
    /// FSCTL_DUPLICATE_EXTENTS_TO_FILE (ReFS / Dev Drive clone).
    pub const FSCTL_DUPLICATE_EXTENTS_TO_FILE: u32 = 0x98_34C;
}

// ---------------------------------------------------------------------------
// Mmap — read-only, RAII, zero-copy view over the binary index
// ---------------------------------------------------------------------------

/// A read-only memory mapping of a file. The kernel hands back page-cache
/// backed pages, so "reading" the index is just pointer arithmetic on the
/// mapped bytes: zero parsing, zero heap allocations.
pub struct Mmap {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for Mmap {}
unsafe impl Sync for Mmap {}

impl Mmap {
    /// Map `file` read-only. Returns an empty mapping for empty files
    /// (mmap() rejects a zero length with EINVAL).
    pub fn map_file(file: &File) -> io::Result<Mmap> {
        use std::os::unix::io::AsRawFd;

        let len = file.metadata()?.len() as usize;
        if len == 0 {
            return Ok(Mmap { ptr: std::ptr::null_mut(), len: 0 });
        }
        let addr = unsafe {
            raw::mmap(
                std::ptr::null_mut(),
                len,
                raw::PROT_READ,
                raw::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if addr as isize == raw::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Mmap { ptr: addr as *mut u8, len })
    }

    /// Convenience: open + map.
    pub fn map_path(path: &Path) -> io::Result<Mmap> {
        let f = File::open(path)?;
        Self::map_file(&f)
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// # Safety
    /// Caller must guarantee the mapped bytes stay valid for `'a` and that
    /// the region really contains the described data.
    #[inline]
    pub unsafe fn as_slice<'a>(&self) -> &'a [u8] {
        std::slice::from_raw_parts(self.ptr, self.len)
    }
}

impl Drop for Mmap {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { raw::munmap(self.ptr as *mut c_void, self.len) };
        }
    }
}

// ---------------------------------------------------------------------------
// FileLock — RAII advisory lock (flock / LockFileEx)
// ---------------------------------------------------------------------------

/// RAII advisory lock. Unlocks on drop, so a panic or early `?` never leaks
/// the store lock.
pub struct FileLock<'a> {
    file: &'a File,
}

impl<'a> FileLock<'a> {
    /// `exclusive`: LOCK_EX vs LOCK_SH. `blocking`: false => LOCK_NB
    /// (returns `ErrorKind::WouldBlock` immediately).
    pub fn acquire(file: &'a File, exclusive: bool, blocking: bool) -> io::Result<FileLock<'a>> {
        let mut op = if exclusive { raw::LOCK_EX } else { raw::LOCK_SH };
        if !blocking {
            op |= raw::LOCK_NB;
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { raw::flock(file.as_raw_fd(), op) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            let mut ol: u64 = 0;
            let mut flags = 0u32;
            if exclusive {
                flags |= raw::LOCKFILE_EXCLUSIVE_LOCK;
            }
            if !blocking {
                flags |= raw::LOCKFILE_FAIL_IMMEDIATELY;
            }
            let rc = unsafe {
                raw::LockFileEx(
                    file.as_raw_handle() as *mut _,
                    flags,
                    0,
                    0xFFFF_FFFF,
                    0xFFFF_FFFF,
                    &mut ol as *mut _ as *mut _,
                )
            };
            if rc == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(FileLock { file })
    }
}

impl Drop for FileLock<'_> {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe { raw::flock(self.file.as_raw_fd(), raw::LOCK_UN) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            let mut ol: u64 = 0;
            unsafe {
                raw::UnlockFileEx(
                    self.file.as_raw_handle() as *mut _,
                    0,
                    0xFFFF_FFFF,
                    0xFFFF_FFFF,
                    &mut ol as *mut _ as *mut _,
                );
            };
        }
    }
}

// ---------------------------------------------------------------------------
// Copy-on-write linking (reflink / clonefile) with hardlink fallback
// ---------------------------------------------------------------------------

/// Which mechanism materialized a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkMethod {
    /// FICLONE / clonefile / duplicate-extents: instant CoW clone.
    Reflink,
    /// std::fs::hard_link fallback (same inode, read-only shared).
    Hardlink,
    /// Last resort: full byte copy.
    Copy,
}

/// Clone `src` to `dst` using the cheapest safe mechanism available:
///
/// 1. reflink (Linux `ioctl FICLONE`, macOS `clonefile`, Windows ReFS
///    `FSCTL_DUPLICATE_EXTENTS_TO_FILE`) — microseconds, 0 extra bytes,
///    safe against later in-place modification of either side.
/// 2. hardlink — one inode, chmod 0555 protects the shared cache.
/// 3. byte copy — only if hardlinking fails (cross-device, exotic FS).
///
/// `dst` must not exist.
pub fn reflink_or_hardlink(src: &Path, dst: &Path) -> io::Result<LinkMethod> {
    if try_reflink(src, dst)? {
        return Ok(LinkMethod::Reflink);
    }
    match std::fs::hard_link(src, dst) {
        Ok(()) => Ok(LinkMethod::Hardlink),
        Err(_) => {
            copy_file(src, dst)?;
            Ok(LinkMethod::Copy)
        }
    }
}

#[cfg(target_os = "linux")]
fn try_reflink(src: &Path, dst: &Path) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;

    let s = File::open(src)?;
    let d = match OpenOptions::new().write(true).create_new(true).open(dst) {
        Ok(f) => f,
        Err(e) => return Err(e),
    };
    let rc = unsafe { raw::ioctl(d.as_raw_fd(), raw::FICLONE, s.as_raw_fd()) };
    if rc == 0 {
        return Ok(true);
    }
    // Any failure (EOPNOTSUPP, EXDEV, ENOTTY, EINVAL, ENOSYS, EPERM, …)
    // means this filesystem can't clone: fall back to a hardlink.
    drop(d);
    let _ = std::fs::remove_file(dst);
    Ok(false)
}

#[cfg(target_os = "macos")]
fn try_reflink(src: &Path, dst: &Path) -> io::Result<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let s = CString::new(src.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let d = CString::new(dst.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let rc = unsafe { raw::clonefile(s.as_ptr(), d.as_ptr(), 0) };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(17) {
        // EEXIST: clonefile doesn't overwrite
        let _ = std::fs::remove_file(dst);
    }
    Ok(false)
}

#[cfg(windows)]
fn try_reflink(src: &Path, dst: &Path) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;

    // ReFS / Dev Drive duplicate-extents clone. Requires both handles open
    // with the right access; if anything fails we simply hardlink instead.
    let s = File::open(src)?;
    let d = OpenOptions::new().write(true).create_new(true).open(dst)?;
    #[repr(C)]
    struct DuplicateExtents {
        source_file: i64,
        source_offset: u64,
        byte_count: u64,
        dest_file: i64,
        dest_offset: u64,
    }
    let len = s.metadata()?.len();
    let req = DuplicateExtents {
        source_file: s.as_raw_handle() as i64,
        source_offset: 0,
        byte_count: len,
        dest_file: d.as_raw_handle() as i64,
        dest_offset: 0,
    };
    let mut returned = 0u32;
    let rc = unsafe {
        raw::DeviceIoControl(
            d.as_raw_handle() as *mut _,
            raw::FSCTL_DUPLICATE_EXTENTS_TO_FILE,
            &req as *const _ as *const _,
            std::mem::size_of::<DuplicateExtents>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Ok(true);
    }
    drop(d);
    let _ = std::fs::remove_file(dst);
    Ok(false)
}

#[cfg(not(any(unix, windows)))]
fn try_reflink(_src: &Path, _dst: &Path) -> io::Result<bool> {
    Ok(false)
}

/// Byte-for-byte copy preserving the permission bits.
pub fn copy_file(src: &Path, dst: &Path) -> io::Result<()> {
    let mut inp = File::open(src)?;
    let mut out = OpenOptions::new().write(true).create_new(true).open(dst)?;
    io::copy(&mut inp, &mut out)?;
    let perm = inp.metadata()?.permissions();
    std::fs::set_permissions(dst, perm)?;
    Ok(())
}

/// chmod 0555 / 0644 (Unix). Used to make hardlinked cache files
/// read-only so a project can never corrupt the shared CAS.
pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

/// Is `path` on a filesystem that supports reflink? (probed once with a
/// throwaway pair of files next to `path`'s directory.)
pub fn reflink_probe(dir: &Path) -> bool {
    let a = dir.join(format!(".skid-probe-a-{}", std::process::id()));
    let b = dir.join(format!(".skid-probe-b-{}", std::process::id()));
    if std::fs::write(&a, b"skid").is_err() {
        return false;
    }
    let ok = reflink_or_hardlink(&a, &b)
        .map(|m| m == LinkMethod::Reflink)
        .unwrap_or(false);
    let _ = std::fs::remove_file(&a);
    let _ = std::fs::remove_file(&b);
    ok
}

// ---------------------------------------------------------------------------
// Terminal / misc
// ---------------------------------------------------------------------------

/// Terminal width via ioctl(TIOCGWINSZ); falls back to 80 columns.
pub fn term_width() -> usize {
    #[cfg(unix)]
    {
        let mut ws = raw::Winsize::default();
        let rc = unsafe { raw::ioctl(1, raw::TIOCGWINSZ, &mut ws as *mut raw::Winsize) };
        if rc == 0 && ws.ws_col > 0 {
            return ws.ws_col as usize;
        }
    }
    80
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn mmap_roundtrip() {
        let dir = std::env::temp_dir().join(format!("skid-sys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("blob.bin");
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &payload).unwrap();

        let m = Mmap::map_path(&p).unwrap();
        let slice = unsafe { m.as_slice() };
        assert_eq!(slice.len(), payload.len());
        assert_eq!(slice, &payload[..]);
        drop(m);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn advisory_lock_exclusive_and_shared() {
        let dir = std::env::temp_dir().join(format!("skid-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("global.lock");
        let f = File::create(&p).unwrap();

        let _l1 = FileLock::acquire(&f, true, false).unwrap();
        // A second non-blocking exclusive lock on the *same* fd succeeds with
        // flock semantics on Linux only when it's a different open file
        // description; open a second handle to prove exclusion.
        let f2 = File::open(&p).unwrap();
        assert!(FileLock::acquire(&f2, true, false).is_err());
        drop(_l1);
        let _l2 = FileLock::acquire(&f2, true, false).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reflink_or_hardlink_produces_identical_bytes() {
        let dir = std::env::temp_dir().join(format!("skid-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src");
        let mut f = File::create(&src).unwrap();
        f.write_all(b"hello skid").unwrap();
        drop(f);

        let dst = dir.join("dst");
        let method = reflink_or_hardlink(&src, &dst).unwrap();
        let mut s = String::new();
        File::open(&dst).unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "hello skid");
        assert!(matches!(method, LinkMethod::Reflink | LinkMethod::Hardlink | LinkMethod::Copy));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn term_width_reasonable() {
        let w = term_width();
        assert!(w >= 1 && w <= 10_000);
    }
}
