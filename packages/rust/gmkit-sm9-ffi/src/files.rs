//! Public exports keep existing permissions and support writable file mounts.
//! Private exports require a writable directory for protected atomic replacement.
use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub(crate) const PEM_LIMIT: usize = 16_384;

fn path_from_utf8(path: &[u8]) -> Option<&Path> {
    if path.is_empty() || path.contains(&0) {
        return None;
    }
    Some(Path::new(std::str::from_utf8(path).ok()?))
}

pub(crate) fn read(path: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let path = path_from_utf8(path)?;
    if !path.is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > PEM_LIMIT as u64 {
        return None;
    }
    let mut pem = Zeroizing::new(Vec::with_capacity(PEM_LIMIT + 1));
    file.take((PEM_LIMIT + 1) as u64)
        .read_to_end(&mut pem)
        .ok()?;
    if pem.is_empty() || pem.len() > PEM_LIMIT {
        return None;
    }
    Some(pem)
}

fn regular(entry: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if entry.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    entry.is_file()
}

pub(crate) fn write(path: &[u8], pem: &[u8], private: bool) -> Option<()> {
    if pem.is_empty() || pem.len() > PEM_LIMIT {
        return None;
    }
    let path = path_from_utf8(path)?;
    match path.symlink_metadata() {
        Ok(entry) if !regular(&entry) => return None,
        Err(e) if e.kind() != ErrorKind::NotFound => return None,
        _ => (),
    }
    if !private {
        return write_public(path, pem);
    }

    let dir = path.parent()?;
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    // Never reuse a destination that might have a permissive ACL, an open
    // reader, or another hard link. No fallback to ordinary file creation.
    let (handle, temporary) = private_temp(dir)?.into_parts();
    // Close the exclusive Windows handle before cleanup, even on errors.
    {
        let mut file = handle;
        #[cfg(windows)]
        windows_acl::owner_only(&file)?;
        file.write_all(pem).ok()?;
        file.sync_all().ok()?;
    }
    temporary.persist(path).ok()?;
    Some(())
}

fn write_public(path: &Path, pem: &[u8]) -> Option<()> {
    let mut options = OpenOptions::new();
    // Use the normal creation mode (0666 subject to umask). Opening without
    // O_TRUNC lets us reject special files before changing existing contents.
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options.open(path).ok()?;
    if !regular(&file.metadata().ok()?) {
        return None;
    }
    file.set_len(0).ok()?;
    file.write_all(pem).ok()?;
    file.sync_all().ok()
}

#[cfg(unix)]
fn private_temp(dir: &Path) -> Option<NamedTempFile> {
    use std::os::unix::fs::PermissionsExt;
    let file = NamedTempFile::new_in(dir).ok()?;
    file.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))
        .ok()?;
    Some(file)
}

#[cfg(windows)]
fn private_temp(dir: &Path) -> Option<NamedTempFile> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, READ_CONTROL, WRITE_DAC};

    // Keep the new file exclusive while replacing any inherited ACL and
    // writing the PEM. persist() is called only after this handle is closed.
    tempfile::Builder::new()
        .make_in(dir, |path| {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .access_mode(FILE_GENERIC_WRITE | READ_CONTROL | WRITE_DAC)
                .share_mode(0)
                .open(path)
        })
        .ok()
}

#[cfg(windows)]
#[path = "windows_acl.rs"]
mod windows_acl;

#[cfg(not(any(unix, windows)))]
fn private_temp(_dir: &Path) -> Option<NamedTempFile> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_atomic_replacement_uses_utf8_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("用户-🔑.pem");
        let bytes = path.to_str().unwrap().as_bytes();
        std::fs::write(&path, b"before").unwrap();
        write(bytes, b"pem", true).unwrap();
        assert_eq!(read(bytes).unwrap().as_slice(), b"pem");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(write(bytes, &vec![1; PEM_LIMIT + 1], true).is_none());
        assert_eq!(read(bytes).unwrap().as_slice(), b"pem");
        std::fs::write(&path, vec![2; PEM_LIMIT + 1]).unwrap();
        assert!(read(bytes).is_none());
        assert!(read(b"bad\0path").is_none());
        assert!(write(b"", b"bad", true).is_none());
        assert!(write(b"\xff", b"bad", true).is_none());
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn refusing_symlink_export_does_not_truncate_target() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("real");
        let link = dir.path().join("link");
        std::fs::write(&file, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        for private in [false, true] {
            assert!(write(link.to_str().unwrap().as_bytes(), b"replacement", private).is_none());
            assert!(link.is_symlink());
        }
        assert_eq!(std::fs::read(file).unwrap(), b"unchanged");
    }

    #[test]
    #[cfg(unix)]
    fn public_exports_observe_umask_and_preserve_existing_mode_and_inode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control");
        std::fs::write(&control, b"").unwrap();
        let path = dir.path().join("public.pem");
        let bytes = path.to_str().unwrap().as_bytes();
        write(bytes, b"long public key", false).unwrap();
        assert_eq!(
            path.metadata().unwrap().mode(),
            control.metadata().unwrap().mode()
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let inode = path.metadata().unwrap().ino();
        write(bytes, b"short", false).unwrap();
        let metadata = path.metadata().unwrap();
        assert_eq!(metadata.ino(), inode);
        assert_eq!(metadata.mode() & 0o777, 0o640);
        assert_eq!(std::fs::read(path).unwrap(), b"short");
    }

    #[test]
    fn private_replacement_does_not_modify_an_existing_hard_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private.pem");
        let old = dir.path().join("old");
        std::fs::write(&old, b"original").unwrap();
        std::fs::hard_link(&old, &path).unwrap();
        write(path.to_str().unwrap().as_bytes(), b"replacement", true).unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"replacement");
        assert_eq!(std::fs::read(old).unwrap(), b"original");
    }
}
