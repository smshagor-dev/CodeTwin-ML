//! Where the desktop keeps its database and working files.
//!
//! Normally the platform app-data folder. `CODETWIN_DATA_DIR` (an absolute
//! path) replaces it for the whole process, so the real application can be
//! run and tested against an isolated profile without touching the user's
//! data.
use std::path::PathBuf;

pub trait DataDirExt {
    fn codetwin_data_dir(&self) -> tauri::Result<PathBuf>;
}

impl<R: tauri::Runtime> DataDirExt for tauri::path::PathResolver<R> {
    fn codetwin_data_dir(&self) -> tauri::Result<PathBuf> {
        match override_dir() {
            Some(dir) => Ok(dir),
            None => self.app_data_dir(),
        }
    }
}

fn override_dir() -> Option<PathBuf> {
    std::env::var_os("CODETWIN_DATA_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}
