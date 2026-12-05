//! Cross-platform mounted disk & storage volume inspector with live refresh.
//!
//! Uses `sysinfo::Disks` to enumerate every mounted volume/drive on Windows,
//! macOS, and Linux, calculate available vs required space (including safety
//! headroom), and allow live re-checking without restarting the terminal.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use sysinfo::Disks;

/// Snapshot of a mounted disk or filesystem volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskVolume {
    /// Device or volume label (e.g. `C:\`, `F:\`, `/`, `/Volumes/Data`).
    pub name: String,
    /// Mount point path.
    pub mount_point: PathBuf,
    /// Filesystem type (e.g. `NTFS`, `APFS`, `ext4`).
    pub file_system: String,
    /// Total capacity in megabytes (MiB).
    pub total_mb: u64,
    /// Currently available free space in megabytes (MiB).
    pub available_mb: u64,
    /// Whether the volume is removable (USB/external drive).
    pub is_removable: bool,
}

impl DiskVolume {
    /// Returns true if this volume has at least `required_mb` free space.
    #[must_use]
    pub const fn can_fit(&self, required_mb: u64) -> bool {
        self.available_mb >= required_mb
    }

    /// Format human-readable capacity string (e.g. `42.3 GB free / 500.0 GB`).
    #[must_use]
    pub fn display_space(&self) -> String {
        let avail_gb = self.available_mb as f64 / 1024.0;
        let total_gb = self.total_mb as f64 / 1024.0;
        format!("{avail_gb:.1} GB free / {total_gb:.1} GB")
    }
}

/// Live storage snapshot across all mounted disks.
#[derive(Debug, Clone, Default)]
pub struct StorageSnapshot {
    /// All detected mounted volumes sorted by mount point.
    pub volumes: Vec<DiskVolume>,
}

impl StorageSnapshot {
    /// Perform a fresh live OS query of all mounted disks and available space.
    #[must_use]
    pub fn scan_live() -> Self {
        let Ok(disks) = Disks::new_with_refreshed_list() else {
            return Self::default();
        };
        let mut volumes: Vec<DiskVolume> = disks
            .into_iter()
            .filter(|d| d.total_space() > 0)
            .map(|d| {
                let mount = d.mount_point().to_path_buf();
                let raw_name = d.name().to_string_lossy().trim().to_owned();
                let name = if raw_name.is_empty() {
                    mount.display().to_string()
                } else {
                    format!("{} ({raw_name})", mount.display())
                };
                DiskVolume {
                    name,
                    mount_point: mount,
                    file_system: d.file_system().to_string_lossy().into_owned(),
                    total_mb: d.total_space() / (1024 * 1024),
                    available_mb: d.available_space() / (1024 * 1024),
                    is_removable: d.is_removable(),
                }
            })
            .collect();

        volumes.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        volumes.dedup_by(|a, b| a.mount_point == b.mount_point);
        Self { volumes }
    }

    /// Returns true if at least one mounted volume has `>= required_mb` available.
    #[must_use]
    pub fn any_volume_fits(&self, required_mb: u64) -> bool {
        self.volumes.iter().any(|v| v.can_fit(required_mb))
    }

    /// Find the volume that contains `path` (longest matching mount prefix),
    /// or fall back to the volume with the most free space.
    #[must_use]
    pub fn default_index_for_path(&self, path: &std::path::Path) -> usize {
        let mut best_idx = None;
        let mut best_len = 0usize;
        let norm_path = path.to_string_lossy().to_ascii_lowercase();

        for (idx, vol) in self.volumes.iter().enumerate() {
            let norm_mount = vol.mount_point.to_string_lossy().to_ascii_lowercase();
            if norm_path.starts_with(&norm_mount) && norm_mount.len() >= best_len {
                best_len = norm_mount.len();
                best_idx = Some(idx);
            }
        }
        best_idx.unwrap_or_else(|| {
            self.volumes
                .iter()
                .enumerate()
                .max_by_key(|(_, v)| v.available_mb)
                .map_or(0, |(idx, _)| idx)
        })
    }
}

/// Format megabytes into a crisp human-readable size (`450 MB` or `2.4 GB`).
#[must_use]
pub fn format_mb(mb: u64) -> String {
    if mb >= 1024 {
        format!("{:.2} GB", mb as f64 / 1024.0)
    } else {
        format!("{mb} MB")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_disk_scan_finds_at_least_one_volume() {
        let snap = StorageSnapshot::scan_live();
        assert!(
            !snap.volumes.is_empty(),
            "expected at least one mounted filesystem volume"
        );
        assert!(snap.any_volume_fits(0));
    }

    #[test]
    fn format_mb_formats_mb_and_gb() {
        assert_eq!(format_mb(512), "512 MB");
        assert_eq!(format_mb(2048), "2.00 GB");
    }
}
