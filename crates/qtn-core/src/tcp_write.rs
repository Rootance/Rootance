//! Bounded writes shared by replica RPC and the encrypted peer mesh.
use std::io::Write;
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

fn is_transient_enobufs(err: &std::io::Error) -> bool {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        if err.raw_os_error() == Some(55) {
            return true;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if err.raw_os_error() == Some(105) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        if err.raw_os_error() == Some(10055) {
            return true;
        }
    }
    let _ = err;
    false
}

pub(crate) fn write_all_chunked_retry(
    stream: &mut TcpStream,
    mut data: &[u8],
    channel: &str,
) -> Result<(), String> {
    const CHUNK: usize = 32 * 1024;
    let deadline = Instant::now() + Duration::from_secs(30);
    while !data.is_empty() {
        let slice = &data[..data.len().min(CHUNK)];
        match stream.write(slice) {
            Ok(0) => return Err(format!("{channel} TCP write returned EOF")),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if is_transient_enobufs(&e) => {
                if Instant::now() >= deadline {
                    return Err(e.to_string());
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}
