//! Bounded wire frames for daemon and worker communication.
pub const STDIN_FRAME_CAP: usize = 1024 * 1024;
use crate::model::Result;
use serde::Serialize;
use std::{
    io::{BufRead, ErrorKind, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

pub fn read_json_line<R: BufRead>(r: &mut R, cap: usize) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    let n = (&mut *r)
        .take((cap + 1) as u64)
        .read_until(b'\n', &mut bytes)?;
    if n == 0 {
        return Ok(None);
    }
    if n > cap || bytes.last() != Some(&b'\n') {
        return Err("protocol frame cap/incomplete".into());
    }
    Ok(Some(bytes))
}

pub fn write_json_line<W: Write, T: Serialize>(w: &mut W, value: &T, cap: usize) -> Result<usize> {
    let encoded = serde_json::to_vec(value)?;
    if encoded.len() + 1 > cap {
        return Err("wire frame exceeds producer cap".into());
    }
    w.write_all(&encoded)?;
    w.write_all(b"\n")?;
    Ok(encoded.len() + 1)
}

/// Read one newline-terminated JSON line from a loopback stream within a total wall-clock
/// deadline so a trickling peer cannot hold the serialized daemon thread past `deadline`.
pub fn read_json_line_deadline(
    stream: &mut TcpStream,
    cap: usize,
    deadline: Duration,
) -> Result<Option<Vec<u8>>> {
    let end = Instant::now() + deadline;
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("request read deadline exceeded".into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let max_read = (cap + 1).saturating_sub(bytes.len()).min(chunk.len());
        if max_read == 0 {
            return Err("protocol frame cap/incomplete".into());
        }
        match stream.read(&mut chunk[..max_read]) {
            Ok(0) => {
                if bytes.is_empty() {
                    return Ok(None);
                }
                return Err("protocol frame cap/incomplete".into());
            }
            Ok(n) => {
                let start = bytes.len();
                bytes.extend_from_slice(&chunk[..n]);
                if let Some(rel) = bytes[start..].iter().position(|b| *b == b'\n') {
                    let line_len = start + rel + 1;
                    if line_len > cap {
                        return Err("protocol frame cap/incomplete".into());
                    }
                    bytes.truncate(line_len);
                    return Ok(Some(bytes));
                }
                if bytes.len() > cap {
                    return Err("protocol frame cap/incomplete".into());
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= end {
                    return Err("request read deadline exceeded".into());
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Write one newline-terminated JSON line to a loopback stream within a total wall-clock deadline.
pub fn write_json_line_deadline<T: Serialize>(
    stream: &mut TcpStream,
    value: &T,
    cap: usize,
    deadline: Duration,
) -> Result<usize> {
    let mut encoded = serde_json::to_vec(value)?;
    encoded.push(b'\n');
    if encoded.len() > cap {
        return Err("wire frame exceeds producer cap".into());
    }
    let end = Instant::now() + deadline;
    let mut written = 0;
    while written < encoded.len() {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("response write deadline exceeded".into());
        }
        stream.set_write_timeout(Some(remaining))?;
        match stream.write(&encoded[written..]) {
            Ok(0) => return Err("response write zero bytes".into()),
            Ok(n) => written += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= end {
                    return Err("response write deadline exceeded".into());
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(encoded.len())
}

#[cfg(test)]
mod producer_frame_bounds_tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn write_json_line_round_trips_and_refuses_over_cap_without_partial_bytes() {
        let mut buf = Vec::new();
        let payload = json!({"op": "ok", "n": 42});
        let written = write_json_line(&mut buf, &payload, 128).unwrap();
        assert_eq!(written, buf.len());
        let read = read_json_line(&mut Cursor::new(&buf), 128).unwrap().unwrap();
        assert_eq!(read, buf);

        let mut oversized_buf = Vec::new();
        let err = write_json_line(&mut oversized_buf, &json!({"body": "x".repeat(64)}), 32)
            .unwrap_err();
        assert!(err.to_string().contains("producer cap"));
        assert!(oversized_buf.is_empty(), "over-cap write must emit zero partial bytes");
    }

    #[test]
    fn trickling_client_closes_at_wall_clock_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let trickle = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            for _ in 0..12 {
                if client.write_all(b"{").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(120));
            }
        });
        let (mut server, _) = listener.accept().unwrap();
        let started = Instant::now();
        let err = read_json_line_deadline(&mut server, 4096, Duration::from_millis(400))
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            err.to_string().contains("deadline"),
            "expected wall-clock deadline error, got: {err}"
        );
        assert!(
            elapsed < Duration::from_millis(1200),
            "trickling peer held reader too long: {elapsed:?}"
        );
        drop(server);
        let _ = trickle.join();
    }
}
