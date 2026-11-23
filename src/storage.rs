//! Recordings use anchored directories, private staging, and exclusive publication.
use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, BufWriter, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
};

pub fn open_at(dir: &File, name: &CStr, flags: i32) -> Result<File> {
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn recording_parent(path: &Path) -> Result<(File, CString)> {
    let absolute = std::path::absolute(path)?;
    let leaf = absolute
        .file_name()
        .context("choose a regular recording file")?
        .as_bytes();
    ensure!(
        !leaf.contains(&b'\\') && !leaf.contains(&b':') && leaf.len() <= 255,
        "Invalid recording filename."
    );
    let name = CString::new(leaf)?;
    let mut dir = File::open("/")?;
    for part in absolute
        .parent()
        .context("choose a recording filename")?
        .components()
    {
        match part {
            Component::Normal(p) => {
                dir = open_at(
                    &dir,
                    &CString::new(p.as_bytes())?,
                    libc::O_RDONLY | libc::O_DIRECTORY,
                )
                .with_context(|| format!("open recording directory {}", p.to_string_lossy()))?
            }
            Component::ParentDir => {
                dir = open_at(&dir, c"..", libc::O_RDONLY | libc::O_DIRECTORY)?;
            }
            Component::RootDir | Component::CurDir => (),
            _ => bail!("unsafe recording directory"),
        }
    }
    Ok((dir, name))
}

pub fn create_recording(path: &Path) -> Result<File> {
    let (dir, name) = recording_parent(path)?;
    open_at(&dir, &name, libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY)
        .with_context(|| format!("create new recording {}", path.display()))
}

pub fn save_json(path: &Path, value: &Value) -> Result<()> {
    publish(path, |file| {
        let mut w = BufWriter::new(file);
        serde_json::to_writer(&mut w, value)?;
        w.write_all(b"\n")?;
        w.flush()?;
        Ok(())
    })
}
pub fn save_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    publish(path, |file| Ok(file.write_all(bytes)?))
}

fn publish(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    let (dir, leaf) = recording_parent(path)?;
    let mut random = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let suffix = u128::from_ne_bytes(random);
    let tmp = CString::new(format!(".mapmon-observation-{suffix:032x}"))?;
    let mut f = open_at(&dir, &tmp, libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY)?;
    struct Staging<'a> {
        dir: &'a File,
        name: &'a CStr,
    }
    impl Drop for Staging<'_> {
        fn drop(&mut self) {
            unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0) };
        }
    }
    let staging = Staging {
        dir: &dir,
        name: &tmp,
    };
    write(&mut f)?;
    f.sync_all()?;
    let fd = dir.as_raw_fd();
    if unsafe { libc::linkat(fd, tmp.as_ptr(), fd, leaf.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("save new recording {}", path.display()));
    }
    drop(staging);
    dir.sync_all()?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_save_rejects_symlink_parents() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let p = root.join("observation");
        save_json(&p, &Value::Bool(true)).unwrap();
        assert!(save_json(&p, &Value::Bool(false)).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "true\n");
        std::os::unix::fs::symlink(&root, root.join("indirect")).unwrap();
        assert!(save_json(&root.join("indirect/save"), &Value::Null).is_err());
    }
    #[test]
    fn user_selected_parent_directory_is_allowed_for_output() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let child = root.join("work");
        std::fs::create_dir(&child).unwrap();
        save_json(&child.join("../capture.json"), &Value::Bool(true)).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("capture.json")).unwrap(),
            "true\n"
        );
    }
}
