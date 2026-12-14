use blocker_core::ipc::{IpcRequest, IpcResponse};

#[cfg(unix)]
pub fn send_request(req: &IpcRequest) -> Result<IpcResponse, String> {
    use blocker_core::paths;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let candidates = [paths::control_sock(), paths::legacy_run_sock()];
    let mut last_err = String::new();
    for sock in candidates {
        match UnixStream::connect(&sock) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let mut payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
                payload.push(b'\n');
                stream.write_all(&payload).map_err(|e| e.to_string())?;
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let mut resp = Vec::new();
                stream.read_to_end(&mut resp).map_err(|e| e.to_string())?;
                return serde_json::from_slice(&resp)
                    .map_err(|e| format!("invalid daemon response: {}", e));
            }
            Err(e) => last_err = format!("{}: {}", sock.display(), e),
        }
    }
    Err(format!("daemon offline ({})", last_err))
}

#[cfg(windows)]
pub fn send_request(req: &IpcRequest) -> Result<IpcResponse, String> {
    use blocker_core::paths;
    use std::fs::OpenOptions;
    use std::io::{BufRead, BufReader, Write};

    let pipe = paths::control_pipe_name();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&pipe)
        .map_err(|e| format!("daemon offline ({}: {})", pipe, e))?;

    let mut payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    payload.push(b'\n');
    file.write_all(&payload).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;

    let mut line = String::new();
    let mut reader = BufReader::new(file);
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    serde_json::from_str(&line).map_err(|e| format!("invalid daemon response: {}", e))
}
