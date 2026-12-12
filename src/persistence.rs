//! Replace application state only after writing the complete new version.

use std::{
    io::{self, Write},
    path::Path,
};

pub(crate) fn write_atomic(path: &Path, data: impl AsRef<[u8]>) -> io::Result<()> {
    // Preserve configuration symlinks by replacing the target in its own directory.
    let target = if path.is_symlink() {
        path.canonicalize()?
    } else {
        path.to_owned()
    };
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data.as_ref())?;
    tmp.as_file().sync_all()?;
    tmp.persist(target).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_content_and_cleans_up_after_failed_persist() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("state");
        write_atomic(&path, "original")?;
        write_atomic(&path, "new")?;
        assert_eq!(std::fs::read_to_string(path)?, "new");
        let blocked = dir.path().join("directory");
        std::fs::create_dir(&blocked)?;
        assert!(write_atomic(&blocked, "failed").is_err());
        assert!(blocked.is_dir());
        assert_eq!(dir.path().read_dir()?.count(), 2);
        Ok(())
    }
}
