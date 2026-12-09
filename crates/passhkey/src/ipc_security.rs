//! Local IPC isolation and peer/server identity verification for Unix sockets and Windows named pipes.

use std::path::Path;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use anyhow::bail;
use anyhow::{Context, Result};

#[cfg(unix)]
pub const UNIX_SOCKET_PROBE_TIMEOUT: Duration = Duration::from_millis(200);

#[cfg(unix)]
fn verify_private_dir_meta(
    dir: &Path,
    meta: &std::fs::Metadata,
    my_euid: libc::uid_t,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    if !meta.file_type().is_dir() {
        bail!(
            "refusing to use {} as private directory: path is not a regular directory",
            dir.display()
        );
    }
    if meta.uid() != my_euid {
        bail!(
            "refusing to use directory {}: owned by UID {} (expected current user UID {my_euid})",
            dir.display(),
            meta.uid()
        );
    }
    let mode = meta.mode() & 0o7777;
    if (mode & 0o077) != 0 {
        bail!(
            "refusing to use directory {} with permissions {:04o} (expected owner-only 0700; refusing to chmod existing directory)",
            dir.display(),
            mode
        );
    }
    Ok(())
}

#[cfg(unix)]
fn verify_private_file_meta(
    path: &Path,
    meta: &std::fs::Metadata,
    my_euid: libc::uid_t,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    if !meta.file_type().is_file() {
        bail!(
            "refusing to use {} as private file: path is not a regular file",
            path.display()
        );
    }
    if meta.uid() != my_euid {
        bail!(
            "refusing to use private file {}: owned by UID {} (expected current user UID {my_euid})",
            path.display(),
            meta.uid()
        );
    }
    if meta.nlink() != 1 {
        bail!(
            "refusing to use private file {}: unexpected link count {} (expected 1)",
            path.display(),
            meta.nlink()
        );
    }
    let mode = meta.mode() & 0o7777;
    if mode != 0o600 {
        bail!(
            "refusing to use private file {} with permissions {:04o} (expected strict 0600)",
            path.display(),
            mode
        );
    }
    Ok(())
}

#[cfg(unix)]
fn verify_safe_ancestor_dir_meta(
    dir: &Path,
    meta: &std::fs::Metadata,
    my_euid: libc::uid_t,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    if !meta.file_type().is_dir() {
        bail!(
            "refusing to traverse non-directory ancestor {}",
            dir.display()
        );
    }
    if meta.uid() != 0 && meta.uid() != my_euid {
        bail!(
            "refusing to traverse ancestor directory {}: owned by UID {} (expected root or current user UID {my_euid})",
            dir.display(),
            meta.uid()
        );
    }
    let mode = meta.mode() & 0o7777;
    // Allow sticky shared directories (e.g. /tmp with 1777) owned by root or the current user,
    // since the sticky bit prevents other users from renaming or unlinking our entries.
    if (mode & 0o022) != 0 && (mode & 0o1000) == 0 {
        bail!(
            "refusing to traverse group- or world-writable ancestor directory {} (mode {:04o})",
            dir.display(),
            mode
        );
    }
    Ok(())
}

#[cfg(unix)]
fn verify_safe_ancestors(start: &Path, my_euid: libc::uid_t) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let abs = std::path::absolute(start)
        .with_context(|| format!("resolving ancestor directory {}", start.display()))?;
    for ancestor in abs.ancestors() {
        let meta = std::fs::symlink_metadata(ancestor)
            .with_context(|| format!("inspecting ancestor directory {}", ancestor.display()))?;
        if meta.file_type().is_symlink() {
            if meta.uid() != 0 && meta.uid() != my_euid {
                bail!(
                    "refusing to traverse symlink ancestor {}: owned by UID {} (expected root or current user UID {my_euid})",
                    ancestor.display(),
                    meta.uid()
                );
            }
            let target = std::fs::metadata(ancestor).with_context(|| {
                format!(
                    "refusing to traverse dangling symlink ancestor {}",
                    ancestor.display()
                )
            })?;
            if !target.file_type().is_dir() {
                bail!(
                    "refusing to traverse symlink ancestor {} pointing to a non-directory",
                    ancestor.display()
                );
            }
        } else {
            verify_safe_ancestor_dir_meta(ancestor, &meta, my_euid)?;
        }
    }
    let canonical = std::fs::canonicalize(&abs)
        .with_context(|| format!("canonicalizing ancestor directory {}", abs.display()))?;
    if canonical != abs {
        for ancestor in canonical.ancestors() {
            let meta = std::fs::symlink_metadata(ancestor)
                .with_context(|| format!("inspecting ancestor directory {}", ancestor.display()))?;
            verify_safe_ancestor_dir_meta(ancestor, &meta, my_euid)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn verify_parent_ancestors(dir: &Path, my_euid: libc::uid_t) -> Result<()> {
    let abs = std::path::absolute(dir)
        .with_context(|| format!("resolving private directory {}", dir.display()))?;
    if let Some(parent) = abs.parent() {
        verify_safe_ancestors(parent, my_euid)?;
    }
    Ok(())
}

#[cfg(unix)]
fn reject_dangling_ancestor(missing: &Path) -> Result<()> {
    let mut cur = missing;
    while !cur.as_os_str().is_empty() {
        match std::fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && std::fs::metadata(cur).is_err() {
                    bail!("refusing to traverse dangling symlink {}", cur.display());
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => match cur.parent() {
                Some(p) if p != cur => cur = p,
                _ => return Ok(()),
            },
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("inspecting ancestor directory {}", cur.display()));
            }
        }
    }
    Ok(())
}

fn effective_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Verify that an existing directory is a private owner-only directory without creating it.
pub fn verify_existing_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        if dir.as_os_str().is_empty() {
            return Ok(());
        }
        let my_euid = unsafe { libc::geteuid() };
        let meta = std::fs::symlink_metadata(dir)
            .with_context(|| format!("inspecting private directory {}", dir.display()))?;
        verify_private_dir_meta(dir, &meta, my_euid)?;
        verify_parent_ancestors(dir, my_euid)
    }
    #[cfg(windows)]
    {
        windows_ipc::verify_existing_private_dir(dir)
    }
}

/// Open (or create) a private owner-only lock file without following symlinks/reparse points or
/// blocking on FIFOs.
pub fn open_private_lock_file(path: &Path) -> Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .with_context(|| format!("opening private lock file {}", path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("inspecting private lock file {}", path.display()))?;
        verify_private_file_meta(path, &meta, unsafe { libc::geteuid() })?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        windows_ipc::open_private_file(path, false)
    }
}

/// Open an existing private file read-only, verifying its parent directory, ownership, strict
/// permissions/DACL, single link count, and absence of symlinks/reparse points. Returns `Ok(None)`
/// only when the file (or its parent directory, with no dangling symlink) does not exist.
pub fn open_existing_private_file_readonly(path: &Path) -> Result<Option<std::fs::File>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let my_euid = unsafe { libc::geteuid() };
        let parent = effective_parent(path);
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                verify_private_dir_meta(parent, &meta, my_euid)?;
                verify_parent_ancestors(parent, my_euid)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                reject_dangling_ancestor(parent)?;
                return Ok(None);
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("inspecting parent directory {}", parent.display()));
            }
        }
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("opening private file {}", path.display()));
            }
        };
        let meta = file
            .metadata()
            .with_context(|| format!("inspecting private file {}", path.display()))?;
        verify_private_file_meta(path, &meta, my_euid)?;
        Ok(Some(file))
    }
    #[cfg(windows)]
    {
        windows_ipc::open_existing_private_file_readonly(path)
    }
}

/// Ensure a private owner-only (`0700`) directory exists without ever running `chmod` on a
/// pre-existing directory. If the directory already exists, it must be a real directory (not a
/// symlink), owned by the current effective UID, with no group/other permission bits (`mode & 0o077 == 0`),
/// and with no untrusted or non-sticky group-/world-writable ancestor directories.
/// If it does not exist, only newly created components are created with mode `0700`.
#[cfg(unix)]
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    if dir.as_os_str().is_empty() {
        return Ok(());
    }

    let my_euid = unsafe { libc::geteuid() };
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            verify_private_dir_meta(dir, &meta, my_euid)?;
            verify_parent_ancestors(dir, my_euid)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Collect missing path components from `dir` upwards until an existing ancestor is found,
            // using `symlink_metadata` (lstat) so dangling symlinks are detected and rejected rather
            // than treated as missing directories.
            let mut to_create = Vec::new();
            let mut cur = dir;
            let mut existing_ancestor = Path::new(".");
            while !cur.as_os_str().is_empty() {
                match std::fs::symlink_metadata(cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() && std::fs::metadata(cur).is_err() {
                            bail!(
                                "refusing to traverse dangling symlink {} while creating private directory {}",
                                cur.display(),
                                dir.display()
                            );
                        }
                        existing_ancestor = cur;
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        to_create.push(cur.to_path_buf());
                        match cur.parent() {
                            Some(p) if p != cur => cur = p,
                            _ => break,
                        }
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("inspecting ancestor directory {}", cur.display())
                        });
                    }
                }
            }
            verify_safe_ancestors(existing_ancestor, my_euid)?;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            for component in to_create.into_iter().rev() {
                match builder.create(&component) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = std::fs::symlink_metadata(&component).with_context(|| {
                            format!("inspecting existing path component {}", component.display())
                        })?;
                        verify_private_dir_meta(&component, &meta, my_euid)?;
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("creating private directory {}", component.display())
                        });
                    }
                }
            }
            // Re-verify the leaf directory we just created (handles concurrent races).
            let meta = std::fs::symlink_metadata(dir)
                .with_context(|| format!("inspecting private directory {}", dir.display()))?;
            verify_private_dir_meta(dir, &meta, my_euid)
        }
        Err(e) => Err(e).with_context(|| format!("inspecting directory {}", dir.display())),
    }
}

#[cfg(unix)]
pub fn ensure_private_socket_dir(socket_path: &Path) -> Result<()> {
    ensure_private_dir(effective_parent(socket_path))
}

/// Only a refused connection to the same socket inode proves the path is stale.
#[cfg(unix)]
pub fn remove_stale_unix_socket(path: &Path) -> Result<()> {
    use socket2::{Domain, SockAddr, Socket, Type};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                bail!(
                    "refusing to remove non-socket path {} before binding Unix socket",
                    path.display()
                );
            }
            // A full listen backlog must not stall startup or be mistaken for a dead peer.
            let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
            probe.set_nonblocking(true)?;
            match probe.connect(&SockAddr::unix(path)?) {
                Ok(()) => bail!("socket {} is already listening", path.display()),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    return Err(e).with_context(|| format!("probing socket {}", path.display()));
                }
            }
            let current = std::fs::symlink_metadata(path)?;
            if (meta.dev(), meta.ino()) != (current.dev(), current.ino()) {
                bail!("socket {} changed during probe", path.display());
            }
            std::fs::remove_file(path)
                .with_context(|| format!("removing stale socket {}", path.display()))?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting socket path {}", path.display())),
    }
}

/// Returned by [`write_private_file_atomic`] when `rename` already replaced the
/// destination on disk, but syncing the parent directory afterwards failed.
/// Callers must treat the new contents as live on disk to avoid RAM/disk divergence.
#[derive(Debug)]
pub(crate) struct PostRenameSyncError(pub(crate) anyhow::Error);

impl std::fmt::Display for PostRenameSyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PostRenameSyncError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

/// Atomically write a private owner-only (`0600` on Unix; protected current-user DACL on Windows)
/// file using a randomized temporary file opened with `create_new(true)` and synced before rename.
/// Callers must ensure the parent directory already exists with appropriate permissions.
pub(crate) fn write_private_file_atomic(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;

    let nonce = passhkey_crypto::random_bytes::<8>().context("generating temp file nonce")?;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        hex::encode(nonce)
    ));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .with_context(|| format!("creating private temp file {}", tmp.display()))?
    };
    #[cfg(windows)]
    let mut file = windows_ipc::open_private_file(&tmp, true)
        .with_context(|| format!("creating private temp file {}", tmp.display()))?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing private temp file {}", tmp.display()));
    }

    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("committing private file {}", path.display()));
    }
    #[cfg(unix)]
    {
        let parent = effective_parent(path);
        let sync_res = std::fs::File::open(parent)
            .with_context(|| format!("opening parent directory {} for sync", parent.display()))
            .and_then(|dir| {
                dir.sync_all()
                    .with_context(|| format!("syncing parent directory {}", parent.display()))
            });
        if let Err(err) = sync_res {
            return Err(PostRenameSyncError(err).into());
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn verify_unix_peer_same_user(stream: &tokio::net::UnixStream) -> Result<()> {
    let cred = stream
        .peer_cred()
        .context("reading Unix socket peer credentials")?;
    let my_euid = unsafe { libc::geteuid() };
    if cred.uid() != my_euid {
        bail!(
            "rejected Unix IPC peer with UID {} (expected current user UID {my_euid})",
            cred.uid()
        );
    }
    Ok(())
}

#[cfg(unix)]
pub fn verify_std_unix_peer_same_user(stream: &std::os::unix::net::UnixStream) -> Result<()> {
    verified_std_unix_peer_pid(stream)?;
    Ok(())
}

/// Verify that the connected Unix socket peer belongs to the current effective user and return
/// its PID when supported by the OS (Linux/Android via `SO_PEERCRED`, macOS via `LOCAL_PEERPID`).
#[cfg(unix)]
pub fn verified_std_unix_peer_pid(stream: &std::os::unix::net::UnixStream) -> Result<Option<u32>> {
    use std::os::unix::io::AsRawFd;

    let my_euid = unsafe { libc::geteuid() };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len != std::mem::size_of::<libc::ucred>() as libc::socklen_t {
            bail!("SO_PEERCRED query failed");
        }
        if cred.uid != my_euid {
            bail!(
                "rejected Unix IPC peer with UID {} (expected current user UID {my_euid})",
                cred.uid
            );
        }
        let pid = u32::try_from(cred.pid).ok().filter(|&p| p > 0);
        Ok(pid)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let mut euid: libc::uid_t = libc::uid_t::MAX;
        let mut egid: libc::gid_t = libc::gid_t::MAX;
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        if rc != 0 {
            bail!("getpeereid query failed");
        }
        if euid != my_euid {
            bail!("rejected Unix IPC peer with UID {euid} (expected current user UID {my_euid})");
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let mut pid: libc::pid_t = 0;
            let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&mut pid as *mut libc::pid_t).cast(),
                    &mut len,
                )
            };
            if rc == 0 && len == std::mem::size_of::<libc::pid_t>() as libc::socklen_t && pid > 0 {
                return Ok(u32::try_from(pid).ok());
            }
        }
        Ok(None)
    }
}

/// Connect to a Unix domain socket with a bounded timeout so a hung listener with a full accept
/// backlog cannot stall callers indefinitely.
#[cfg(unix)]
pub fn connect_unix_socket_timeout(
    socket_path: &Path,
    timeout: Duration,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use socket2::{Domain, SockAddr, Socket, Type};
    use std::io::{Error, ErrorKind};
    use std::os::unix::io::AsRawFd;

    let addr = SockAddr::unix(socket_path)?;
    let sock = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    sock.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;

    loop {
        match sock.connect(&addr) {
            Ok(()) => break,
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(Error::new(
                        ErrorKind::TimedOut,
                        "Unix socket connect timed out",
                    ));
                }
                let wait_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd: sock.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
                if rc == 0 {
                    return Err(Error::new(
                        ErrorKind::TimedOut,
                        "Unix socket connect timed out",
                    ));
                }
                if rc < 0 {
                    let err = Error::last_os_error();
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                if let Some(err) = sock.take_error()? {
                    return Err(err);
                }
                sock.set_nonblocking(false)?;
                return Ok(sock.into());
            },
            // On Linux, a full AF_UNIX listen backlog returns EAGAIN without queuing the socket.
            Err(e)
                if e.kind() == ErrorKind::WouldBlock
                    || e.raw_os_error() == Some(libc::EAGAIN)
                    || e.kind() == ErrorKind::Interrupted =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(Error::new(
                        ErrorKind::TimedOut,
                        "Unix socket connect timed out",
                    ));
                }
                if e.kind() != ErrorKind::Interrupted {
                    std::thread::sleep(remaining.min(Duration::from_millis(10)));
                }
            }
            Err(e) => return Err(e),
        }
    }

    sock.set_nonblocking(false)?;
    Ok(sock.into())
}

/// Connect to a Unix socket (with timeout), verify the listening peer runs as the current user,
/// and return its PID. Returns `Ok(None)` if the socket is absent or refused, and `Err` if the
/// connect times out or the peer fails verification.
#[cfg(unix)]
pub fn verified_unix_socket_peer_pid(socket_path: &Path) -> Result<Option<u32>> {
    match connect_unix_socket_timeout(socket_path, UNIX_SOCKET_PROBE_TIMEOUT) {
        Ok(stream) => verified_std_unix_peer_pid(&stream),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e).with_context(|| format!("connecting to socket {}", socket_path.display())),
    }
}

#[cfg(any(windows, test))]
fn windows_current_user_pipe_sddl(sid: &str) -> String {
    format!("O:{sid}D:P(A;;GA;;;{sid})")
}

#[cfg(any(windows, test))]
fn windows_current_user_dir_sddl(sid: &str) -> String {
    format!("O:{sid}D:P(A;OICI;GA;;;{sid})")
}

#[cfg(windows)]
#[allow(non_camel_case_types, clippy::upper_case_acronyms)]
pub mod windows_ipc {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;
    use std::ptr;

    use anyhow::{Context, Result, bail};
    use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};

    type HANDLE = *mut c_void;
    type PSID = *mut c_void;
    type PSECURITY_DESCRIPTOR = *mut c_void;
    type BOOL = i32;
    type DWORD = u32;

    const TOKEN_QUERY: DWORD = 0x0008;
    const TOKEN_USER_CLASS: DWORD = 1;
    const SDDL_REVISION_1: DWORD = 1;
    const FILE_ATTRIBUTE_DIRECTORY: DWORD = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: DWORD = 0x400;
    const FILE_FLAG_OPEN_REPARSE_POINT: DWORD = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: DWORD = 0x0200_0000;
    const FILE_READ_ATTRIBUTES: DWORD = 0x0080;
    const READ_CONTROL: DWORD = 0x0002_0000;
    const GENERIC_READ: DWORD = 0x8000_0000;
    const GENERIC_WRITE: DWORD = 0x4000_0000;
    const FILE_SHARE_READ: DWORD = 1;
    const FILE_SHARE_WRITE: DWORD = 2;
    const FILE_SHARE_DELETE: DWORD = 4;
    const CREATE_NEW: DWORD = 1;
    const OPEN_EXISTING: DWORD = 3;
    const OPEN_ALWAYS: DWORD = 4;
    const FILE_TYPE_DISK: DWORD = 1;
    const SE_FILE_OBJECT: DWORD = 1;
    const SE_KERNEL_OBJECT: DWORD = 6;
    const OWNER_SECURITY_INFORMATION: DWORD = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: DWORD = 0x0000_0004;
    const ACL_SIZE_INFORMATION_CLASS: DWORD = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;
    const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
    const WIN_LOCAL_SYSTEM_SID: i32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: i32 = 26;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PATH_NOT_FOUND: i32 = 3;
    const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
    const ERROR_PIPE_BUSY: i32 = 231;
    const PROCESS_TERMINATE: DWORD = 0x0001;
    const SYNCHRONIZE: DWORD = 0x0010_0000;
    const WAIT_OBJECT_0: DWORD = 0x0000_0000;
    pub const SECURITY_SQOS_PRESENT: DWORD = 0x0010_0000;
    pub const SECURITY_IDENTIFICATION: DWORD = 0x0001_0000;

    #[repr(C)]
    struct SID_AND_ATTRIBUTES {
        sid: PSID,
        attributes: DWORD,
    }

    #[repr(C)]
    struct TOKEN_USER {
        user: SID_AND_ATTRIBUTES,
    }

    #[repr(C)]
    struct SECURITY_ATTRIBUTES {
        n_length: DWORD,
        lp_security_descriptor: PSECURITY_DESCRIPTOR,
        b_inherit_handle: BOOL,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FILETIME {
        dw_low_date_time: DWORD,
        dw_high_date_time: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BY_HANDLE_FILE_INFORMATION {
        dw_file_attributes: DWORD,
        ft_creation_time: FILETIME,
        ft_last_access_time: FILETIME,
        ft_last_write_time: FILETIME,
        dw_volume_serial_number: DWORD,
        n_file_size_high: DWORD,
        n_file_size_low: DWORD,
        n_number_of_links: DWORD,
        n_file_index_high: DWORD,
        n_file_index_low: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ACL_SIZE_INFORMATION {
        ace_count: DWORD,
        acl_bytes_in_use: DWORD,
        acl_bytes_free: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ACE_HEADER {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ACCESS_ALLOWED_ACE {
        header: ACE_HEADER,
        mask: DWORD,
        sid_start: DWORD,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateDirectoryW(path: *const u16, attrs: *const SECURITY_ATTRIBUTES) -> BOOL;
        fn CreateFileW(
            path: *const u16,
            access: DWORD,
            share: DWORD,
            attrs: *const SECURITY_ATTRIBUTES,
            disposition: DWORD,
            flags: DWORD,
            template: HANDLE,
        ) -> HANDLE;
        fn GetFileInformationByHandle(
            file: HANDLE,
            file_information: *mut BY_HANDLE_FILE_INFORMATION,
        ) -> BOOL;
        fn GetFileType(file: HANDLE) -> DWORD;
        fn GetCurrentProcess() -> HANDLE;
        fn GetCurrentThread() -> HANDLE;
        fn CloseHandle(h: HANDLE) -> BOOL;
        fn LocalFree(h: *mut c_void) -> *mut c_void;
        fn GetLastError() -> DWORD;
        fn GetNamedPipeServerProcessId(pipe: HANDLE, server_process_id: *mut DWORD) -> BOOL;
        fn OpenProcess(desired_access: DWORD, inherit_handle: BOOL, process_id: DWORD) -> HANDLE;
        fn TerminateProcess(process: HANDLE, exit_code: u32) -> BOOL;
        fn WaitForSingleObject(handle: HANDLE, milliseconds: DWORD) -> DWORD;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: HANDLE,
            desired_access: DWORD,
            token_handle: *mut HANDLE,
        ) -> BOOL;
        fn OpenThreadToken(
            thread_handle: HANDLE,
            desired_access: DWORD,
            open_as_self: BOOL,
            token_handle: *mut HANDLE,
        ) -> BOOL;
        fn GetTokenInformation(
            token_handle: HANDLE,
            token_information_class: DWORD,
            token_information: *mut c_void,
            token_information_length: DWORD,
            return_length: *mut DWORD,
        ) -> BOOL;
        fn ConvertSidToStringSidW(sid: PSID, string_sid: *mut *mut u16) -> BOOL;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: DWORD,
            security_descriptor: *mut PSECURITY_DESCRIPTOR,
            security_descriptor_size: *mut DWORD,
        ) -> BOOL;
        fn GetSecurityInfo(
            handle: HANDLE,
            object_type: DWORD,
            security_info: DWORD,
            ppsid_owner: *mut PSID,
            ppsid_group: *mut PSID,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
        ) -> DWORD;
        fn GetAclInformation(
            acl: *const c_void,
            acl_information: *mut c_void,
            acl_information_length: DWORD,
            acl_information_class: DWORD,
        ) -> BOOL;
        fn GetAce(acl: *const c_void, ace_index: DWORD, ace: *mut *mut c_void) -> BOOL;
        fn EqualSid(sid1: PSID, sid2: PSID) -> BOOL;
        fn IsValidSid(sid: PSID) -> BOOL;
        fn IsWellKnownSid(sid: PSID, well_known_sid_type: i32) -> BOOL;
        fn ImpersonateNamedPipeClient(named_pipe: HANDLE) -> BOOL;
        fn RevertToSelf() -> BOOL;
    }

    fn invalid_handle() -> HANDLE {
        ptr::without_provenance_mut(usize::MAX)
    }

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != invalid_handle() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMem(*mut c_void);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    /// Heap-backed, `u64`-aligned `TOKEN_USER` buffer; moving the `Vec` preserves its heap address
    /// so the embedded `user.sid` pointer stays valid for the lifetime of `self`.
    struct TokenUserBuf(Vec<u64>);

    impl TokenUserBuf {
        fn sid(&self) -> PSID {
            // SAFETY: `query_token_user_buf` validates alignment, initialized length, and a
            // non-null valid `user.sid` inside `self.0`.
            unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).user.sid }
        }
    }

    fn query_token_user_buf(token: HANDLE) -> Result<TokenUserBuf> {
        const _: () = assert!(std::mem::align_of::<u64>() >= std::mem::align_of::<TOKEN_USER>());
        let mut needed: DWORD = 0;
        let ok = unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed)
        };
        if ok != 0
            || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
            || (needed as usize) < std::mem::size_of::<TOKEN_USER>()
        {
            bail!("GetTokenInformation size probe failed");
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        let mut returned: DWORD = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut returned,
            )
        };
        if ok == 0 || (returned as usize) < std::mem::size_of::<TOKEN_USER>() {
            bail!("GetTokenInformation(TokenUser) failed");
        }
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).user.sid };
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            bail!("GetTokenInformation(TokenUser) returned an invalid SID");
        }
        Ok(TokenUserBuf(buf))
    }

    fn current_process_user_buf() -> Result<TokenUserBuf> {
        let mut token: HANDLE = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            bail!("OpenProcessToken failed");
        }
        let _guard = OwnedHandle(token);
        query_token_user_buf(token)
    }

    /// Return the current Windows user's SID string (e.g. `S-1-5-21-...`).
    pub fn current_user_sid_string() -> Result<String> {
        let buf = current_process_user_buf()?;
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(buf.sid(), &mut wide_ptr) };
        if ok == 0 || wide_ptr.is_null() {
            bail!("ConvertSidToStringSidW failed");
        }
        let _mem = LocalMem(wide_ptr as *mut c_void);
        let mut len = 0usize;
        unsafe {
            while *wide_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_ptr, len);
            Ok(String::from_utf16_lossy(slice))
        }
    }

    /// Per-user default Windows named pipe path scoped strictly to the current user's SID.
    /// Fails closed if the current user SID cannot be resolved.
    pub fn default_windows_pipe_name() -> Result<String> {
        let sid = current_user_sid_string()
            .context("resolving current Windows user SID for default named pipe")?;
        Ok(format!(r"\\.\pipe\passhkey-ssh-agent-{sid}"))
    }

    /// Create a Windows named pipe server restricted via an explicit current-user owner and
    /// protected current-user-only DACL (`O:<USER_SID>D:P(A;;GA;;;<USER_SID>)`) and rejecting
    /// remote network clients. Setting `O:<USER_SID>` ensures the pipe is owned by `TokenUser`
    /// rather than `BUILTIN\Administrators` when running elevated.
    pub fn create_current_user_pipe_server(
        pipe_name: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer> {
        crate::config::validate_windows_pipe_name(pipe_name)?;
        let sid = current_user_sid_string().context("resolving current Windows user SID")?;
        let sd = sddl_to_security_descriptor(&super::windows_current_user_pipe_sddl(&sid))?;
        let mut sa = security_attributes(&sd);

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true);
        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                &mut sa as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
        }
        .with_context(|| format!("creating restricted Windows named pipe {pipe_name}"))
    }

    /// # Safety
    /// Both `sid` and `my_sid` must be valid SID pointers.
    unsafe fn is_self_or_privileged_sid(sid: PSID, my_sid: PSID) -> bool {
        unsafe {
            EqualSid(my_sid, sid) != 0
                || IsWellKnownSid(sid, WIN_LOCAL_SYSTEM_SID) != 0
                || IsWellKnownSid(sid, WIN_BUILTIN_ADMINISTRATORS_SID) != 0
        }
    }

    /// Verify that a Windows kernel object handle is owned by the current user's SID.
    ///
    /// # Safety
    /// `handle` must be a valid open Windows kernel object handle for the duration of the call.
    unsafe fn verify_windows_raw_handle_owner(handle: HANDLE) -> Result<()> {
        let my_buf = current_process_user_buf()?;
        let my_sid = my_buf.sid();

        let mut owner_sid: PSID = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        let _sd_mem = LocalMem(if rc == 0 { sd } else { ptr::null_mut() });
        if rc != 0 || owner_sid.is_null() {
            bail!("GetSecurityInfo failed for named pipe server (error {rc})");
        }

        if unsafe { IsValidSid(owner_sid) } == 0 || unsafe { EqualSid(my_sid, owner_sid) } == 0 {
            bail!("Windows named pipe server owner SID does not match current user");
        }
        Ok(())
    }

    /// Verify that an open filesystem handle (opened with `FILE_FLAG_OPEN_REPARSE_POINT` and
    /// `READ_CONTROL`) is a non-reparse disk file/directory owned by the current user (or
    /// SYSTEM/Administrators for directories) whose DACL grants access only to the current user,
    /// `NT AUTHORITY\SYSTEM`, and `BUILTIN\Administrators`.
    ///
    /// # Safety
    /// `handle` must be a valid open filesystem handle for the duration of the call.
    unsafe fn verify_windows_handle_private(
        handle: HANDLE,
        path: &Path,
        expect_dir: bool,
        strict_self_owner: bool,
    ) -> Result<()> {
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
            bail!(
                "refusing to use {}: not a regular disk filesystem object",
                path.display()
            );
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("inspecting {}", path.display()));
        }
        if info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!("refusing to use reparse point {}", path.display());
        }
        let is_dir = info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if expect_dir {
            if !is_dir {
                bail!("refusing non-directory {}", path.display());
            }
        } else {
            if is_dir {
                bail!("refusing directory {} as a private file", path.display());
            }
            if info.n_number_of_links != 1 {
                bail!(
                    "refusing private file {}: unexpected link count {} (expected 1)",
                    path.display(),
                    info.n_number_of_links
                );
            }
        }

        let my_buf = current_process_user_buf()?;
        let my_sid = my_buf.sid();
        let mut owner_sid: PSID = ptr::null_mut();
        let mut dacl: *mut c_void = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        let _sd_mem = LocalMem(if rc == 0 { sd } else { ptr::null_mut() });
        if rc != 0 || owner_sid.is_null() {
            bail!("GetSecurityInfo failed for {} (error {rc})", path.display());
        }
        if unsafe { IsValidSid(owner_sid) } == 0 {
            bail!("refusing to use {}: invalid owner SID", path.display());
        }
        let owner_ok = if strict_self_owner {
            unsafe { EqualSid(my_sid, owner_sid) != 0 }
        } else {
            unsafe { is_self_or_privileged_sid(owner_sid, my_sid) }
        };
        if !owner_ok {
            bail!(
                "refusing to use {}: owner SID is not trusted for the current user",
                path.display()
            );
        }
        // A NULL DACL grants unrestricted access to Everyone.
        if dacl.is_null() {
            bail!(
                "refusing to use {}: missing DACL grants unrestricted access",
                path.display()
            );
        }

        let mut acl_info = ACL_SIZE_INFORMATION::default();
        let ok = unsafe {
            GetAclInformation(
                dacl.cast_const(),
                (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as DWORD,
                ACL_SIZE_INFORMATION_CLASS,
            )
        };
        if ok == 0 {
            bail!("GetAclInformation failed for {}", path.display());
        }
        for idx in 0..acl_info.ace_count {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(dacl.cast_const(), idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                bail!("GetAce({idx}) failed for {}", path.display());
            }
            let header = unsafe { ptr::read_unaligned(ace_ptr.cast::<ACE_HEADER>()) };
            match header.ace_type {
                ACCESS_ALLOWED_ACE_TYPE => {
                    if (header.ace_size as usize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() {
                        bail!("refusing to use {}: truncated DACL ACE", path.display());
                    }
                    // Offset from `ace_ptr` directly so provenance covers the variable-length SID.
                    let sid_ptr = unsafe {
                        ace_ptr
                            .cast::<u8>()
                            .add(std::mem::offset_of!(ACCESS_ALLOWED_ACE, sid_start))
                            .cast::<c_void>()
                    };
                    if unsafe { IsValidSid(sid_ptr) } == 0
                        || !unsafe { is_self_or_privileged_sid(sid_ptr, my_sid) }
                    {
                        bail!(
                            "refusing to use {}: DACL grants access to an untrusted SID",
                            path.display()
                        );
                    }
                }
                ACCESS_DENIED_ACE_TYPE
                | ACCESS_DENIED_OBJECT_ACE_TYPE
                | ACCESS_DENIED_CALLBACK_ACE_TYPE => {}
                other => {
                    bail!(
                        "refusing to use {}: DACL contains unsupported ACE type {other}",
                        path.display()
                    );
                }
            }
        }
        Ok(())
    }

    fn is_not_found(err: &std::io::Error) -> bool {
        err.kind() == std::io::ErrorKind::NotFound
            || matches!(
                err.raw_os_error(),
                Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
            )
    }

    fn verify_existing_private_dir_if_present(dir: &Path) -> Result<bool> {
        if dir.as_os_str().is_empty() {
            return Ok(true);
        }
        let wide = wide_path(dir)?;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == invalid_handle() {
            let err = std::io::Error::last_os_error();
            if is_not_found(&err) {
                return Ok(false);
            }
            return Err(err)
                .with_context(|| format!("opening directory {} for ACL check", dir.display()));
        }
        let _guard = OwnedHandle(handle);
        unsafe { verify_windows_handle_private(handle, dir, true, false)? };
        Ok(true)
    }

    pub fn verify_existing_private_dir(dir: &Path) -> Result<()> {
        if !verify_existing_private_dir_if_present(dir)? {
            bail!("private directory {} does not exist", dir.display());
        }
        Ok(())
    }

    pub fn verify_windows_pipe_server_owner(client: &NamedPipeClient) -> Result<()> {
        unsafe { verify_windows_raw_handle_owner(client.as_raw_handle() as HANDLE) }
    }

    pub fn verify_windows_file_owner(file: &std::fs::File) -> Result<()> {
        unsafe { verify_windows_raw_handle_owner(file.as_raw_handle() as HANDLE) }
    }

    fn sddl_to_security_descriptor(sddl: &str) -> Result<LocalMem> {
        let mut wide: Vec<u16> = sddl.encode_utf16().collect();
        wide.push(0);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            bail!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
        }
        Ok(LocalMem(sd))
    }

    fn security_attributes(sd: &LocalMem) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            n_length: std::mem::size_of::<SECURITY_ATTRIBUTES>() as DWORD,
            lp_security_descriptor: sd.0,
            b_inherit_handle: 0,
        }
    }

    fn wide_path(path: &Path) -> Result<Vec<u16>> {
        use std::os::windows::ffi::OsStrExt;

        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            bail!("NUL in Windows path");
        }
        wide.push(0);
        Ok(wide)
    }

    /// Apply the DACL at creation, before a file could inherit access from a shared directory,
    /// and verify reparse-point absence, single link count, owner SID, and DACL on the opened
    /// handle (including when `OPEN_ALWAYS` opens a pre-existing file).
    pub(crate) fn open_private_file(path: &Path, create_new: bool) -> Result<std::fs::File> {
        let wide = wide_path(path)?;
        let sid = current_user_sid_string()?;
        let sd = sddl_to_security_descriptor(&super::windows_current_user_pipe_sddl(&sid))?;
        let attrs = security_attributes(&sd);
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &attrs,
                if create_new { CREATE_NEW } else { OPEN_ALWAYS },
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == invalid_handle() {
            return Err(std::io::Error::last_os_error().into());
        }
        let file = unsafe { std::fs::File::from_raw_handle(handle) };
        unsafe {
            verify_windows_handle_private(file.as_raw_handle() as HANDLE, path, false, true)?;
        }
        Ok(file)
    }

    /// Open an existing private file read-only after checking its parent directory and its own
    /// handle for reparse points, single link count, owner SID, and restrictive DACL.
    pub fn open_existing_private_file_readonly(path: &Path) -> Result<Option<std::fs::File>> {
        let parent = super::effective_parent(path);
        if !verify_existing_private_dir_if_present(parent)? {
            return Ok(None);
        }
        let wide = wide_path(path)?;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == invalid_handle() {
            let err = std::io::Error::last_os_error();
            if is_not_found(&err) {
                return Ok(None);
            }
            return Err(err).with_context(|| format!("opening private file {}", path.display()));
        }
        let file = unsafe { std::fs::File::from_raw_handle(handle) };
        unsafe {
            verify_windows_handle_private(file.as_raw_handle() as HANDLE, path, false, true)?;
        }
        Ok(Some(file))
    }

    /// Create missing directories with a protected current-user-only DACL without modifying
    /// pre-existing ACLs, and verify owner SID, DACL, and absence of reparse points on the leaf
    /// directory and any component created (including after `AlreadyExists`).
    pub fn ensure_private_dir(dir: &Path) -> Result<()> {
        use std::os::windows::fs::MetadataExt;

        if dir.as_os_str().is_empty() {
            return Ok(());
        }
        let sid = current_user_sid_string()?;
        let sd = sddl_to_security_descriptor(&super::windows_current_user_dir_sddl(&sid))?;
        let attrs = security_attributes(&sd);
        let ancestors: Vec<_> = dir
            .ancestors()
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        let count = ancestors.len();
        for (idx, path) in ancestors.into_iter().rev().enumerate() {
            let mut must_verify_private = idx + 1 == count;
            match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    must_verify_private = true;
                    let wide = wide_path(path)?;
                    if unsafe { CreateDirectoryW(wide.as_ptr(), &attrs) } == 0 {
                        let error = std::io::Error::last_os_error();
                        if error.kind() != std::io::ErrorKind::AlreadyExists {
                            return Err(error).with_context(|| {
                                format!("creating private directory {}", path.display())
                            });
                        }
                    }
                }
                Ok(meta) => {
                    if !must_verify_private
                        && (!meta.is_dir()
                            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
                    {
                        bail!("refusing non-directory or reparse point {}", path.display());
                    }
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("inspecting directory {}", path.display()));
                }
            }
            if must_verify_private {
                verify_existing_private_dir(path)?;
            }
        }
        Ok(())
    }

    /// Process handle opened for a Windows named pipe server whose owner SID matched the current user.
    pub struct VerifiedProcessHandle {
        handle: OwnedHandle,
        pid: u32,
    }

    // SAFETY: Win32 process handles belong to the process handle table and are valid across threads.
    unsafe impl Send for VerifiedProcessHandle {}

    impl VerifiedProcessHandle {
        pub fn wait_exit(&self, timeout: std::time::Duration) -> bool {
            // Clamp below u32::MAX because 0xFFFF_FFFF is Win32 INFINITE.
            let ms = timeout.as_millis().min(u128::from(u32::MAX - 1)) as DWORD;
            unsafe { WaitForSingleObject(self.handle.0, ms) == WAIT_OBJECT_0 }
        }

        pub fn terminate(&self) -> Result<()> {
            if unsafe { TerminateProcess(self.handle.0, 0) } == 0 {
                let err = unsafe { GetLastError() };
                // Process may have exited concurrently before TerminateProcess completed.
                if self.wait_exit(std::time::Duration::ZERO) {
                    return Ok(());
                }
                bail!("TerminateProcess failed for PID {} (error {err})", self.pid);
            }
            Ok(())
        }
    }

    /// Open a Windows named pipe, verify its server is owned by the current user, and open a
    /// `SYNCHRONIZE | PROCESS_TERMINATE` handle to the server process while the pipe is held open.
    /// Returns `Ok(None)` if the named pipe does not exist.
    pub fn open_verified_pipe_server_process(
        pipe_path: &Path,
    ) -> Result<Option<VerifiedProcessHandle>> {
        use std::os::windows::fs::OpenOptionsExt;

        crate::config::validate_windows_pipe_path(pipe_path)?;

        let file = {
            let mut attempt = 0;
            loop {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                    .open(pipe_path)
                {
                    Ok(f) => break f,
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 9 => {
                        attempt += 1;
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::NotFound
                            || e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) =>
                    {
                        return Ok(None);
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("opening named pipe {}", pipe_path.display())
                        });
                    }
                }
            }
        };

        verify_windows_file_owner(&file)?;

        let mut pid: DWORD = 0;
        if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle() as HANDLE, &mut pid) } == 0
            || pid == 0
            || pid == std::process::id()
        {
            return Ok(None);
        }

        let proc_handle = unsafe { OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
        if proc_handle.is_null() {
            return Ok(None);
        }
        Ok(Some(VerifiedProcessHandle {
            handle: OwnedHandle(proc_handle),
            pid,
        }))
    }

    /// Verify that the connected Windows named pipe client runs as the current user's SID.
    pub fn verify_windows_pipe_client_same_user(server: &NamedPipeServer) -> Result<()> {
        let my_buf = current_process_user_buf()?;
        let my_sid = my_buf.sid();

        let handle = server.as_raw_handle() as HANDLE;
        if unsafe { ImpersonateNamedPipeClient(handle) } == 0 {
            bail!("ImpersonateNamedPipeClient failed");
        }

        let mut thread_token: HANDLE = ptr::null_mut();
        let open_ok =
            unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut thread_token) };
        let revert_ok = unsafe { RevertToSelf() };
        if revert_ok == 0 {
            // Never return a Tokio worker thread to the pool while still impersonating a client.
            std::process::abort();
        }
        let _token_guard =
            (open_ok != 0 && !thread_token.is_null()).then(|| OwnedHandle(thread_token));
        if _token_guard.is_none() {
            bail!("OpenThreadToken failed for named pipe client");
        }
        let client_buf = query_token_user_buf(thread_token)?;

        if unsafe { EqualSid(my_sid, client_buf.sid()) } == 0 {
            bail!("rejected Windows named pipe client with mismatched user SID");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pipe_sddl_sets_explicit_owner_and_protected_dacl() {
        let sid = "S-1-5-21-123456789-987654321-111111111-1001";
        assert_eq!(
            windows_current_user_pipe_sddl(sid),
            "O:S-1-5-21-123456789-987654321-111111111-1001D:P(A;;GA;;;S-1-5-21-123456789-987654321-111111111-1001)"
        );
        assert_eq!(
            windows_current_user_dir_sddl(sid),
            "O:S-1-5-21-123456789-987654321-111111111-1001D:P(A;OICI;GA;;;S-1-5-21-123456789-987654321-111111111-1001)"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_directory_creation_preserves_existing_acl() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("passhkey-acl-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir)?;
        let acl = || -> Result<Vec<u8>> {
            let output = std::process::Command::new("icacls.exe")
                .arg(&dir)
                .output()?;
            anyhow::ensure!(output.status.success(), "icacls failed");
            Ok(output.stdout)
        };
        let before = acl()?;
        windows_ipc::ensure_private_dir(&dir)?;
        let nested = dir.join("private").join("state");
        windows_ipc::ensure_private_dir(&nested)?;
        assert!(nested.is_dir());
        assert_eq!(acl()?, before);
        let file = nested.join("lock");
        drop(windows_ipc::open_private_file(&file, true)?);
        assert!(windows_ipc::open_private_file(&file, true).is_err());
        assert!(windows_ipc::ensure_private_dir(&file).is_err());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn remove_stale_unix_socket_refuses_regular_files_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("passhkey_rm_sock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_private_dir(&dir).unwrap();

        let missing = dir.join("missing.sock");
        assert!(remove_stale_unix_socket(&missing).is_ok());

        let regular = dir.join("not_a_socket");
        std::fs::write(&regular, b"important").unwrap();
        assert!(remove_stale_unix_socket(&regular).is_err());
        assert!(regular.exists(), "regular file must not be removed");

        let link = dir.join("link.sock");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(remove_stale_unix_socket(&link).is_err());
        assert!(
            link.symlink_metadata().is_ok(),
            "symlink must not be removed"
        );

        let sock = dir.join("real.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(remove_stale_unix_socket(&sock).is_err());
        assert!(std::os::unix::net::UnixStream::connect(&sock).is_ok());
        drop(listener);
        assert!(remove_stale_unix_socket(&sock).is_ok());
        assert!(!sock.exists(), "stale Unix socket should be removed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_private_file_lock_and_ancestor_checks() -> Result<()> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("passhkey_priv_{}", uuid::Uuid::new_v4()));
        let leaf = root.join("leaf");
        ensure_private_dir(&leaf)?;

        // Missing file and missing parent return Ok(None).
        assert!(
            open_existing_private_file_readonly(&leaf.join("absent"))
                .unwrap()
                .is_none()
        );
        assert!(
            open_existing_private_file_readonly(&root.join("no_such_dir/absent"))
                .unwrap()
                .is_none()
        );

        // Strict 0600 regular file succeeds; 0644, 0700, hardlink, symlink, and FIFO fail.
        let file_path = leaf.join("state.json");
        write_private_file_atomic(&file_path, b"{}")?;
        assert!(open_existing_private_file_readonly(&file_path)?.is_some());

        for bad_mode in [0o644, 0o640, 0o700, 0o400] {
            std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(bad_mode))?;
            assert!(
                open_existing_private_file_readonly(&file_path).is_err(),
                "mode {bad_mode:04o}"
            );
        }
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o600))?;

        let hard = leaf.join("hard.json");
        std::fs::hard_link(&file_path, &hard)?;
        assert!(open_existing_private_file_readonly(&file_path).is_err());
        std::fs::remove_file(&hard)?;
        assert!(open_existing_private_file_readonly(&file_path)?.is_some());

        let sym = leaf.join("sym.json");
        std::os::unix::fs::symlink(&file_path, &sym)?;
        assert!(open_existing_private_file_readonly(&sym).is_err());
        assert!(open_private_lock_file(&sym).is_err());

        let dangling = leaf.join("dangling.json");
        std::os::unix::fs::symlink(leaf.join("nope"), &dangling)?;
        assert!(open_existing_private_file_readonly(&dangling).is_err());

        let fifo = leaf.join("pipe.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes())?;
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(open_existing_private_file_readonly(&fifo).is_err());
        assert!(open_private_lock_file(&fifo).is_err());

        // Lock file creation works and enforces 0600.
        let lock = leaf.join("state.lock");
        let _lf = open_private_lock_file(&lock)?;
        assert_eq!(
            std::fs::metadata(&lock)?.permissions().mode() & 0o7777,
            0o600
        );

        // Permissive parent directory (0755) is rejected by open_existing_private_file_readonly.
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o755))?;
        assert!(open_existing_private_file_readonly(&file_path).is_err());
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700))?;

        // Group-writable non-sticky ancestor is rejected; sticky 01777 and 0755 ancestors pass.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o770))?;
        assert!(ensure_private_dir(&leaf).is_err());
        assert!(ensure_private_dir(&root.join("new_child")).is_err());
        assert!(open_existing_private_file_readonly(&file_path).is_err());

        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o1777))?;
        assert!(ensure_private_dir(&leaf).is_ok());
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755))?;
        assert!(ensure_private_dir(&leaf).is_ok());
        assert!(open_existing_private_file_readonly(&file_path)?.is_some());

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
