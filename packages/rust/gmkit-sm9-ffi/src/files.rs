//! PEM files are bounded on read and atomically replaced on successful export.
use std::fs::File;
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

pub(crate) fn write(path: &[u8], pem: &[u8]) -> Option<()> {
    if pem.is_empty() || pem.len() > PEM_LIMIT {
        return None;
    }
    let path = path_from_utf8(path)?;
    match path.symlink_metadata() {
        Ok(entry) if !entry.is_file() => return None,
        Err(e) if e.kind() != ErrorKind::NotFound => return None,
        _ => (),
    }
    let dir = path.parent()?;
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    // A fresh file in the destination directory avoids following the target
    // through symlinks or reusing a pre-existing, overly permissive mode.
    let mut file = NamedTempFile::new_in(dir).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .ok()?;
    }
    file.write_all(pem).ok()?;
    file.as_file().sync_all().ok()?;
    file.persist(path).ok()?;
    Some(())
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
        write(bytes, b"pem").unwrap();
        assert_eq!(read(bytes).unwrap().as_slice(), b"pem");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(write(bytes, &vec![1; PEM_LIMIT + 1]).is_none());
        assert_eq!(read(bytes).unwrap().as_slice(), b"pem");
        std::fs::write(&path, vec![2; PEM_LIMIT + 1]).unwrap();
        assert!(read(bytes).is_none());
        assert!(read(b"bad\0path").is_none());
        assert!(write(b"", b"bad").is_none());
        assert!(write(b"\xff", b"bad").is_none());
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
        assert!(write(link.to_str().unwrap().as_bytes(), b"replacement").is_none());
        assert_eq!(std::fs::read(file).unwrap(), b"unchanged");
    }
}
