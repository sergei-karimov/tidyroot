//! Moving items to the user's real macOS Trash via `NSFileManager`.

use std::io;
use std::path::{Path, PathBuf};

use objc2::rc::Retained;
use objc2_foundation::{
    NSError, NSFileManager, NSSearchPathDirectory, NSSearchPathDomainMask, NSString, NSURL,
};

fn ns_error(e: &NSError) -> io::Error {
    io::Error::other(e.localizedDescription().to_string())
}

fn url_to_path(url: &NSURL) -> io::Result<PathBuf> {
    let p = url
        .path()
        .ok_or_else(|| io::Error::other("URL has no path"))?;
    Ok(PathBuf::from(p.to_string()))
}

/// The current user's Trash folder (independent of `$HOME`).
pub fn trash_dir() -> io::Result<PathBuf> {
    let fm = NSFileManager::defaultManager();
    let url = fm
        .URLForDirectory_inDomain_appropriateForURL_create_error(
            NSSearchPathDirectory::TrashDirectory,
            NSSearchPathDomainMask::UserDomainMask,
            None,
            false,
        )
        .map_err(|e| ns_error(&e))?;
    url_to_path(&url)
}

/// Moves `path` (a symlink is moved as a link) to the Trash and returns its new location.
pub fn move_to_trash(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path must be absolute: {}", path.display()),
        ));
    }
    std::fs::symlink_metadata(path)?;
    let utf8 = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8"))?;
    let ns_path = NSString::from_str(utf8);
    let url: Retained<NSURL> = NSURL::fileURLWithPath(&ns_path);
    let fm = NSFileManager::defaultManager();
    let mut result: Option<Retained<NSURL>> = None;
    fm.trashItemAtURL_resultingItemURL_error(&url, Some(&mut result))
        .map_err(|e| ns_error(&e))?;
    let res = result.ok_or_else(|| io::Error::other("Trash returned no resulting URL"))?;
    url_to_path(&res)
}
