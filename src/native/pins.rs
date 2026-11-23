//! A bounded walk of one bpffs directory selected by the caller.
use super::kernel;
use crate::{records::valid_pin_path, storage::open_at};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, File, ReadDir},
    io,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

// O_PATH permits traversal of execute-only ancestors. Never resolve a symlink
// in a caller-supplied component, including the directory itself.
fn open_path(path: &Path) -> Result<File> {
    let mut dir = File::open("/")?;
    for component in path.components() {
        match component {
            Component::RootDir => (),
            Component::Normal(name) => {
                dir = open_at(&dir, &CString::new(name.as_bytes())?, libc::O_PATH)?
            }
            _ => anyhow::bail!("invalid pin path component"),
        }
    }
    Ok(dir)
}

fn mount_id(file: &File) -> Result<u64> {
    kernel::fdinfo(file.as_raw_fd())
        .get("mnt_id")
        .and_then(|s| s.parse().ok())
        .context("cannot verify the pin mount identity")
}

struct Directory {
    file: File,
    path: PathBuf,
    entries: ReadDir,
}
impl Directory {
    fn open(file: File, path: PathBuf) -> Result<Self> {
        let entries = fs::read_dir(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        Ok(Self {
            file,
            path,
            entries,
        })
    }
}

struct Limits {
    entries: usize,
    bytes: usize,
    deadline: Instant,
}

fn walk(
    root: Directory,
    lookup: impl Fn(&File) -> Result<Option<u32>>,
    limits: Limits,
) -> Result<Value> {
    let mount = mount_id(&root.file)?;
    let mut stack = vec![root];
    let mut visited = 0;
    let mut unreadable = 0;
    let mut bytes = 0;
    let mut bindings = BTreeMap::new();
    let stop = loop {
        let depth = stack.len();
        let Some(dir) = stack.last_mut() else {
            break "end";
        };
        if Instant::now() >= limits.deadline {
            break "time_limit";
        }
        let Some(entry) = dir.entries.next() else {
            stack.pop();
            continue;
        };
        if visited == limits.entries {
            break "entry_limit";
        }
        visited += 1;
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                unreadable += 1;
                stack.pop();
                continue;
            }
        };
        let name = entry.file_name();
        let path = dir.path.join(&name);
        let Some(path_str) = path.to_str().filter(|s| valid_pin_path(s)) else {
            unreadable += 1;
            continue;
        };
        let classify = (|| -> Result<Option<Directory>> {
            let file = open_at(&dir.file, &CString::new(name.as_bytes())?, libc::O_PATH)?;
            let meta = file.metadata()?;
            if meta.is_symlink() {
                return Ok(None);
            }
            ensure!(mount_id(&file)? == mount, "different mount");
            if meta.is_dir() {
                ensure!(depth < 32, "directory depth limit");
                return Ok(Some(Directory::open(file, path.clone())?));
            }
            if !meta.is_file() {
                return Ok(None);
            }
            if let Some(id) = lookup(&file)? {
                // The directory or leaf may have been replaced during lookup.
                // Confirm that this spelling still names the same pinned inode.
                let check = open_path(&path)?;
                let current = check.metadata()?;
                ensure!(
                    mount_id(&check)? == mount
                        && current.dev() == meta.dev()
                        && current.ino() == meta.ino(),
                    "pin changed during lookup"
                );
                let size = serde_json::to_vec(&json!({"id":id,"path":path_str}))?.len() + 1;
                bytes += size;
                if bytes <= limits.bytes {
                    bindings.insert(path_str.to_owned(), id);
                }
            }
            Ok(None)
        })();
        match classify {
            Ok(Some(child)) => stack.push(child),
            Ok(None) => (),
            Err(_) => unreadable += 1,
        }
        if bytes > limits.bytes {
            break "byte_limit";
        }
    };
    let rows: Vec<_> = bindings
        .into_iter()
        .map(|(path, id)| json!({"id":id,"path":path}))
        .collect();
    Ok(json!({"bindings": rows, "visited":visited, "unreadable":unreadable, "stop":stop}))
}

pub(super) fn scan(path: &Path) -> Result<Value> {
    let file = open_path(path).context("open pin directory without following symlinks")?;
    ensure!(
        file.metadata()?.is_dir(),
        "pin directory must be a directory"
    );
    let mut stat = std::mem::MaybeUninit::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        unsafe { stat.assume_init() }.f_type == libc::BPF_FS_MAGIC,
        "pin directory is not on bpffs"
    );
    let root = Directory::open(file, path.to_owned()).context("read pin directory entries")?;
    walk(
        root,
        kernel::Map::pinned_id,
        Limits {
            entries: 4096,
            bytes: 512 * 1024,
            deadline: Instant::now() + Duration::from_millis(750),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn limits() -> Limits {
        Limits {
            entries: 4096,
            bytes: 512 * 1024,
            deadline: Instant::now() + Duration::from_secs(5),
        }
    }
    fn root(path: &Path) -> Directory {
        Directory::open(open_path(path).unwrap(), path.to_owned()).unwrap()
    }
    #[test]
    fn pin_paths_are_absolute_canonical_and_printable() {
        for bad in ["", "relative", "/a//z", "/a/", "/./x", "/a/../b", "/x\nz"] {
            assert!(!valid_pin_path(bad));
        }
        assert!(valid_pin_path("/"));
        assert!(valid_pin_path("/var/one dir/maps"));
    }
    #[test]
    fn scanning_requires_bpffs_and_refuses_symlink_components() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().canonicalize().unwrap();
        symlink(&path, path.join("link")).unwrap();
        fs::create_dir(path.join("nested")).unwrap();
        assert!(scan(&path).unwrap_err().to_string().contains("bpffs"));
        assert!(scan(&path.join("link")).is_err());
        assert!(open_path(&path.join("link/nested")).is_err());
    }
    #[test]
    fn directory_walker_keeps_multiple_bindings_and_counts_unreadable_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().canonicalize().unwrap();
        fs::create_dir(path.join("nested")).unwrap();
        fs::write(path.join("a"), []).unwrap();
        fs::write(path.join("nested/b"), []).unwrap();
        fs::write(path.join("denied"), []).unwrap();
        symlink(&path, path.join("symlink")).unwrap();
        let denied = path.join("denied").metadata().unwrap().ino();
        let result = walk(
            root(&path),
            |f| {
                ensure!(f.metadata()?.ino() != denied, "unreadable");
                Ok(Some(5))
            },
            limits(),
        )
        .unwrap();
        assert_eq!(
            result,
            json!({"bindings":[{"id":5,"path":path.join("a")},{"id":5,"path":path.join("nested/b")}],"visited":5,"unreadable":1,"stop":"end"})
        );
        for (entries, bytes, stop) in [(0, 8192, "entry_limit"), (4096, 0, "byte_limit")] {
            let result = walk(
                root(&path),
                |_| Ok(Some(1)),
                Limits {
                    entries,
                    bytes,
                    ..limits()
                },
            )
            .unwrap();
            assert_eq!(result["stop"], stop);
            assert_eq!(result["bindings"], json!([]));
        }
        let result = walk(
            root(&path),
            |_| Ok(Some(1)),
            Limits {
                deadline: Instant::now(),
                ..limits()
            },
        )
        .unwrap();
        assert_eq!(result["stop"], "time_limit");
    }
    #[test]
    fn replaced_pin_is_not_associated_with_the_original_path() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().canonicalize().unwrap();
        let pin = path.join("alias");
        fs::write(&pin, []).unwrap();
        let result = walk(
            root(&path),
            |_| {
                fs::remove_file(&pin)?;
                fs::write(&pin, [])?;
                Ok(Some(1))
            },
            Limits {
                entries: 1,
                ..limits()
            },
        )
        .unwrap();
        assert_eq!(result["bindings"], json!([]));
        assert_eq!(result["unreadable"], 1);
    }
}
