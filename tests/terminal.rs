//! Drive the published entry point with a real terminal, including a resize mid-session.
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    process::{Child, Command},
    ptr, thread,
    time::{Duration, Instant},
};
struct Session {
    master: File,
    child: Child,
}
impl Session {
    fn open(w: u16, h: u16) -> Self {
        let size = libc::winsize {
            ws_row: h,
            ws_col: w,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (mut m, mut s) = (-1, -1);
        // The kernel initializes both descriptors on success. Each descriptor
        // is transferred exactly once to File and closed by its owner.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut m,
                    &mut s,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &size as *const _ as *mut _,
                )
            },
            0
        );
        let mut master = unsafe { File::from_raw_fd(m) };
        let slave = unsafe { File::from_raw_fd(s) };
        assert_eq!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        let child = Command::new(env!("CARGO_BIN_EXE_bpf-map-monitor"))
            .args(["ui", "--from", "docs/assets/inventory.json"])
            .env("TERM", "xterm-256color")
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave)
            .spawn()
            .unwrap();
        master.flush().unwrap();
        Self { master, child }
    }
    fn expect(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(7);
        let mut bytes = vec![];
        while Instant::now() < deadline {
            let mut buf = [0u8; 8192];
            match self.master.read(&mut buf) {
                Ok(n) => bytes.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}: {}", String::from_utf8_lossy(&bytes)),
            };
            if String::from_utf8_lossy(&bytes).contains(needle) {
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
        panic!(
            "Expected {needle:?}; received {:?}",
            String::from_utf8_lossy(&bytes)
        );
    }
    fn keys(&mut self, s: &[u8]) {
        self.master.write_all(s).unwrap();
    }
    fn resize(&self, w: u16, h: u16) {
        let sz = libc::winsize {
            ws_row: h,
            ws_col: w,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(
            unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &sz) },
            0
        );
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
#[test]
fn navigate_filter_resize_inspect_and_restore_terminal() {
    let mut tty = Session::open(110, 32);
    tty.expect("Selected map");
    tty.keys(b"/");
    tty.expect("Filter maps");
    tty.keys(b"requests\r");
    tty.expect("requests");
    tty.resize(36, 24);
    tty.keys(b"\r");
    tty.expect("Map details");
    tty.keys(b"\x1b");
    tty.expect("Map inventory");
    tty.keys(b"z");
    tty.expect("Sort maps");
    tty.keys(b"\r");
    tty.expect("Map inventory");
    tty.keys(b"q");
    tty.expect("\x1b[?1049l");
    assert!(tty.child.wait().unwrap().success());
}
