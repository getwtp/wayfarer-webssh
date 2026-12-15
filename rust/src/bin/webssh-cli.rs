//! A terminal-free driver: connect over TCP, run a command or a shell, print what
//! comes back. This is how the client is tested against a real SSH server, and it
//! is the reference for what any other host has to do.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use webssh::{Config, Session, State};

struct Args {
    host: String,
    port: u16,
    user: String,
    password: String,
    term: String,
    exec: Option<String>,
    timeout: Duration,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        host: "127.0.0.1".into(),
        port: 22,
        user: std::env::var("USER").unwrap_or_else(|_| "root".into()),
        password: String::new(),
        term: "xterm-256color".into(),
        exec: None,
        timeout: Duration::from_secs(20),
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--host" => args.host = value()?,
            "--port" => args.port = value()?.parse().map_err(|_| "bad port")?,
            "--user" => args.user = value()?,
            "--password" => args.password = value()?,
            "--term" => args.term = value()?,
            "--exec" => args.exec = Some(value()?),
            "--timeout" => {
                let secs: u64 = value()?.parse().map_err(|_| "bad timeout")?;
                args.timeout = Duration::from_secs(secs);
            }
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(args)
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("webssh-cli: {e}");
            std::process::exit(2);
        }
    };

    let mut tcp = match TcpStream::connect((args.host.as_str(), args.port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("webssh-cli: connect {}:{}: {e}", args.host, args.port);
            std::process::exit(1);
        }
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_millis(20)));

    let mut session = Session::new(Config {
        user: args.user.clone(),
        password: args.password.clone(),
        term: args.term.clone(),
        cols: 80,
        rows: 24,
        command: args.exec.clone(),
    });

    let started = Instant::now();
    let mut buf = [0u8; 16384];
    loop {
        if session.is_closed() || started.elapsed() > args.timeout {
            break;
        }
        for chunk in split(&session.take_out()) {
            if tcp.write_all(&chunk).is_err() {
                break;
            }
        }
        match tcp.read(&mut buf) {
            Ok(0) => {
                session.close("the server closed the connection");
                break;
            }
            Ok(n) => session.feed(&buf[..n]),
            Err(e) if would_block(&e) => {}
            Err(e) => {
                session.close(&format!("read failed: {e}"));
                break;
            }
        }
        let out = session.take_screen();
        if !out.is_empty() {
            let _ = std::io::stdout().write_all(&out);
            let _ = std::io::stdout().flush();
        }
    }

    if let Some(reason) = session.close_reason() {
        if session.exit_status().is_none() {
            eprintln!("webssh-cli: {reason}");
        }
    }
    std::process::exit(
        session
            .exit_status()
            .unwrap_or(if session.state() == State::Closed {
                1
            } else {
                0
            }),
    );
}

fn split(bytes: &[u8]) -> Vec<Vec<u8>> {
    if bytes.is_empty() {
        Vec::new()
    } else {
        vec![bytes.to_vec()]
    }
}

fn would_block(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}
