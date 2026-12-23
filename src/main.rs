// Minimal frpc: TCP proxies + token auth + reconnect. Compatible with
// official frps v1 wire protocol (no tcp_mux: one TCP conn per work conn).
// Supports use_encryption (AES-128-CFB, pbkdf2-sha1 key from token) and
// use_compression (snappy framing; encoder emits uncompressed chunks).
mod crypto;
mod yamux;
use crypto::*;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone)]
struct Proxy { name: String, remote_port: u16, local_ip: String, local_port: u16, enc: bool, comp: bool }
#[derive(Clone)]
struct Cfg { addr: String, port: u16, token: String, user: String, proxies: Vec<Proxy> }

fn parse_cfg(path: &str) -> io::Result<Cfg> {
    let text = std::fs::read_to_string(path)?;
    let mut sections: Vec<(String, HashMap<String, String>)> = Vec::new();
    let mut cur: Option<(String, HashMap<String, String>)> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(s) = cur.take() { sections.push(s); }
            cur = Some((line[1..line.len()-1].trim().to_string(), HashMap::new()));
        } else if let Some((_, map)) = cur.as_mut() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_lowercase(), v.trim().trim_matches('"').to_string());
            }
        }
    }
    if let Some(s) = cur.take() { sections.push(s); }
    let common = sections.iter().find(|(n, _)| n == "common").map(|(_, m)| m.clone()).unwrap_or_default();
    let get = |m: &HashMap<String,String>, k: &str| m.get(k).cloned().unwrap_or_default();
    let mut proxies = Vec::new();
    for (name, m) in &sections {
        if name == "common" { continue; }
        if get(m, "type") != "tcp" { eprintln!("[{}] skip non-tcp proxy", name); continue; }
        proxies.push(Proxy {
            name: name.clone(),
            remote_port: get(m, "remote_port").parse().unwrap_or(0),
            local_ip: { let v = get(m, "local_ip"); if v.is_empty() { "127.0.0.1".into() } else { v } },
            local_port: get(m, "local_port").parse().unwrap_or(0),
            enc: get(m, "use_encryption") == "true",
            comp: get(m, "use_compression") == "true",
        });
    }
    Ok(Cfg {
        addr: get(&common, "server_addr"),
        port: get(&common, "server_port").parse().unwrap_or(7000),
        token: get(&common, "token"),
        user: get(&common, "user"),
        proxies,
    })
}

fn hostname(cfg: &Cfg) -> String {
    // Report the router's own hostname so frps shows which machine this is.
    // OpenWrt's factory default "OpenWrt" is identical on every router, so
    // fall back to the first proxy name (e.g. SH-AC2100-SSH -> SH-AC2100),
    // then to "frpc-rust".
    if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let h = s.trim();
        if !h.is_empty() && h != "OpenWrt" { return h.to_string(); }
    }
    if let Some(p) = cfg.proxies.first() {
        let n = p.name.strip_suffix("-SSH").unwrap_or(&p.name);
        if !n.is_empty() { return n.to_string(); }
    }
    "frpc-rust".into()
}
fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0) }
fn auth_key(token: &str, ts: i64) -> String { md5_hex(format!("{}{}", token, ts).as_bytes()) }
fn esc(s: &str) -> String { s.replace('\\', "\\\\").replace('"', "\\\"") }
fn json_str(json: &str, key: &str) -> String {
    let pat = format!("\"{}\":\"", key);
    if let Some(i) = json.find(&pat) {
        let rest = &json[i + pat.len()..];
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => { if let Some(n) = chars.next() { out.push(match n { 'n' => '\n', 't' => '\t', 'r' => '\r', _ => n }); } }
                _ => out.push(c),
            }
        }
        out
    } else { String::new() }
}

fn write_msg(w: &mut impl Write, typ: u8, json: &str) -> io::Result<()> {
    let mut buf = Vec::with_capacity(9 + json.len());
    buf.push(typ);
    buf.extend_from_slice(&(json.len() as i64).to_be_bytes());
    buf.extend_from_slice(json.as_bytes());
    w.write_all(&buf)?;
    w.flush()
}
fn read_msg(r: &mut impl Read) -> io::Result<(u8, String)> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr)?;
    let len = i64::from_be_bytes(hdr[1..9].try_into().unwrap());
    if !(0..=10240).contains(&len) { return Err(io::Error::new(io::ErrorKind::InvalidData, "msg too long")); }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)?;
    Ok((hdr[0], String::from_utf8_lossy(&body).into_owned()))
}

// Encrypted stream (AES-CFB, IV prepended per direction like golib)
struct EncWriter { inner: yamux::Stream, cfb: Cfb, iv: [u8; 16], iv_sent: bool }
impl Write for EncWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        let mut out = Vec::with_capacity(buf.len() + 16);
        if !self.iv_sent { out.extend_from_slice(&self.iv); self.iv_sent = true; }
        let mut data = buf.to_vec();
        self.cfb.apply(&mut data);
        out.extend_from_slice(&data);
        self.inner.write_all(&out)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> { self.inner.flush() }
}
struct EncReader { inner: yamux::Stream, key: [u8; 16], cfb: Option<Cfb>, iv_buf: Vec<u8> }
impl Read for EncReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cfb.is_none() {
            while self.iv_buf.len() < 16 {
                let mut tmp = [0u8; 16];
                let n = self.inner.read(&mut tmp[..16 - self.iv_buf.len()])?;
                if n == 0 { return Ok(0); }
                self.iv_buf.extend_from_slice(&tmp[..n]);
            }
            let iv: [u8; 16] = self.iv_buf[..16].try_into().unwrap();
            self.cfb = Some(Cfb::new(&self.key, iv, false));
        }
        let n = self.inner.read(buf)?;
        if n > 0 { self.cfb.as_mut().unwrap().apply(&mut buf[..n]); }
        Ok(n)
    }
}

fn rand_iv() -> [u8; 16] {
    let mut iv = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") { let _ = f.read_exact(&mut iv); }
    iv
}

// Snappy framing: encoder emits identifier + uncompressed chunks.
struct SnapWriter<W: Write> { inner: W, header_sent: bool }
impl<W: Write> Write for SnapWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.header_sent {
            self.inner.write_all(&[0xff, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y'])?;
            self.header_sent = true;
        }
        for chunk in buf.chunks(65536) {
            let len = chunk.len() + 4;
            let mut hdr = [0x01u8, (len & 0xff) as u8, ((len >> 8) & 0xff) as u8, ((len >> 16) & 0xff) as u8];
            self.inner.write_all(&hdr)?;
            hdr = mask_crc(crc32c(chunk)).to_le_bytes();
            self.inner.write_all(&hdr)?;
            self.inner.write_all(chunk)?;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> { self.inner.flush() }
}
struct SnapReader<R: Read> { inner: R, buf: Vec<u8>, pos: usize }
impl<R: Read> SnapReader<R> {
    fn fill(&mut self) -> io::Result<bool> {
        loop {
            let mut hdr = [0u8; 4];
            match self.inner.read_exact(&mut hdr) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                Err(e) => return Err(e),
            }
            let typ = hdr[0];
            let len = (hdr[1] as usize) | ((hdr[2] as usize) << 8) | ((hdr[3] as usize) << 16);
            if len > 4 * 1024 * 1024 { return Err(io::Error::new(io::ErrorKind::InvalidData, "snappy chunk too big")); }
            let mut body = vec![0u8; len];
            self.inner.read_exact(&mut body)?;
            match typ {
                0xff => continue, // stream identifier
                0x00 => { // compressed: crc + snappy block
                    if body.len() < 4 { return Err(io::Error::new(io::ErrorKind::InvalidData, "snappy short")); }
                    self.buf = snappy_decompress(&body[4..])
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "snappy decode"))?;
                    self.pos = 0;
                    if !self.buf.is_empty() { return Ok(true); }
                }
                0x01 => { // uncompressed: crc + raw
                    if body.len() < 4 { return Err(io::Error::new(io::ErrorKind::InvalidData, "snappy short")); }
                    self.buf = body[4..].to_vec();
                    self.pos = 0;
                    if !self.buf.is_empty() { return Ok(true); }
                }
                0x80..=0xfe => continue, // skippable
                _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "snappy chunk type")),
            }
        }
    }
}
impl<R: Read> Read for SnapReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.buf.len() && !self.fill()? { return Ok(0); }
        let n = std::cmp::min(buf.len(), self.buf.len() - self.pos);
        buf[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn copy_dir(mut r: impl Read + Send + 'static, mut w: impl Write + Send + 'static, shutdown: Box<dyn Fn() + Send>) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 16384];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => if w.write_all(&buf[..n]).is_err() { break; },
            }
        }
        let _ = w.flush();
        shutdown();
    });
}

fn handle_work(cfg: Arc<Cfg>, run_id: String, key: [u8; 16], session: Arc<yamux::Session>) {
    let res: io::Result<()> = (|| {
        let mut conn = session.open_stream()?;
        let ts = now();
        write_msg(&mut conn, b'w', &format!(
            "{{\"run_id\":\"{}\",\"privilege_key\":\"{}\",\"timestamp\":{}}}",
            esc(&run_id), auth_key(&cfg.token, ts), ts))?;
        let mut rd = conn.clone();
        let (typ, body) = read_msg(&mut rd)?;
        if typ != b's' { return Err(io::Error::new(io::ErrorKind::InvalidData, "expected StartWorkConn")); }
        let err = json_str(&body, "error");
        if !err.is_empty() { eprintln!("work conn error: {}", err); return Ok(()); }
        let proxy_name = json_str(&body, "proxy_name");
        let proxy = cfg.proxies.iter().find(|p| p.name == proxy_name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown proxy"))?.clone();
        let local = TcpStream::connect((proxy.local_ip.as_str(), proxy.local_port))?;
        local.set_nodelay(true).ok();
        // read path: conn -> [decrypt] -> [snappy] -> local
        // write path: local -> [snappy] -> [encrypt] -> conn
        let conn_rd = conn.clone();
        let local_wr = local.try_clone()?;
        let local_rd = local.try_clone()?;
        let sc = conn.clone(); let sl = local.try_clone()?;
        let shutdown1: Box<dyn Fn() + Send> = Box::new(move || { sc.close_write(); let _ = sl.shutdown(std::net::Shutdown::Both); });
        let sc2 = conn.clone(); let sl2 = local.try_clone()?;
        let shutdown2: Box<dyn Fn() + Send> = Box::new(move || { sc2.close_write(); let _ = sl2.shutdown(std::net::Shutdown::Both); });
        if proxy.enc && proxy.comp {
            let er = EncReader { inner: conn_rd, key, cfb: None, iv_buf: Vec::new() };
            copy_dir(SnapReader { inner: er, buf: Vec::new(), pos: 0 }, local_wr, shutdown1);
            let ew = EncWriter { inner: conn, cfb: Cfb::new(&key, rand_iv(), true), iv: [0;16], iv_sent: false };
            // fix iv: generate once
            let mut ew = ew; ew.iv = rand_iv(); ew.cfb = Cfb::new(&key, ew.iv, true);
            copy_dir(local_rd, SnapWriter { inner: ew, header_sent: false }, shutdown2);
        } else if proxy.enc {
            let er = EncReader { inner: conn_rd, key, cfb: None, iv_buf: Vec::new() };
            copy_dir(er, local_wr, shutdown1);
            let iv = rand_iv();
            let ew = EncWriter { inner: conn, cfb: Cfb::new(&key, iv, true), iv, iv_sent: false };
            copy_dir(local_rd, ew, shutdown2);
        } else if proxy.comp {
            copy_dir(SnapReader { inner: conn_rd, buf: Vec::new(), pos: 0 }, local_wr, shutdown1);
            copy_dir(local_rd, SnapWriter { inner: conn, header_sent: false }, shutdown2);
        } else {
            copy_dir(conn_rd, local_wr, shutdown1);
            copy_dir(local_rd, conn, shutdown2);
        }
        Ok(())
    })();
    if let Err(e) = res { eprintln!("work conn: {}", e); }
}

fn session(cfg: &Arc<Cfg>, run_id: &str) -> io::Result<()> {
    let key = derive_key(cfg.token.as_bytes());
    let tcp = TcpStream::connect((cfg.addr.as_str(), cfg.port))?;
    tcp.set_nodelay(true).ok();
    let mux = yamux::Session::new(tcp);
    let mut conn = mux.open_stream()?;
    let ts = now();
    write_msg(&mut conn, b'o', &format!(
        "{{\"version\":\"0.72.0\",\"hostname\":\"{}\",\"os\":\"linux\",\"arch\":\"mipsle\",\"user\":\"{}\",\"privilege_key\":\"{}\",\"timestamp\":{},\"run_id\":\"{}\",\"pool_count\":1}}",
        esc(&hostname(cfg)), esc(&cfg.user), auth_key(&cfg.token, ts), ts, esc(run_id)))?;
    let mut plain_rd = conn.clone();
    let (typ, body) = read_msg(&mut plain_rd)?;
    if typ != b'1' { return Err(io::Error::new(io::ErrorKind::InvalidData, "expected LoginResp")); }
    let err = json_str(&body, "error");
    if !err.is_empty() { return Err(io::Error::new(io::ErrorKind::PermissionDenied, err)); }
    let server_run_id = json_str(&body, "run_id");
    let run_id = if server_run_id.is_empty() { run_id.to_string() } else { server_run_id };
    eprintln!("login ok, run_id={}", run_id);
    
    // control channel encrypted after login
    let iv = rand_iv();
    let writer = Arc::new(Mutex::new(EncWriter { inner: conn.clone(), cfb: Cfb::new(&key, iv, true), iv, iv_sent: false }));
    let mut reader = EncReader { inner: conn, key, cfb: None, iv_buf: Vec::new() };
    for p in &cfg.proxies {
        let name = if cfg.user.is_empty() { p.name.clone() } else { format!("{}.{}", cfg.user, p.name) };
        let mut w = writer.lock().unwrap();
        write_msg(&mut *w, b'p', &format!(
            "{{\"proxy_name\":\"{}\",\"proxy_type\":\"tcp\",\"use_encryption\":{},\"use_compression\":{},\"remote_port\":{}}}",
            esc(&name), p.enc, p.comp, p.remote_port))?;
    }
    // heartbeat
    {
        let writer = writer.clone();
        let token = cfg.token.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(30));
            let ts = now();
            let mut w = writer.lock().unwrap();
            if write_msg(&mut *w, b'h', &format!(
                "{{\"privilege_key\":\"{}\",\"timestamp\":{}}}", auth_key(&token, ts), ts)).is_err() { break; }
        });
    }
    loop {
        let (typ, body) = read_msg(&mut reader)?;
        match typ {
            b'2' => {
                let err = json_str(&body, "error");
                if err.is_empty() {
                    eprintln!("[{}] proxy started, remote {}", json_str(&body, "proxy_name"), json_str(&body, "remote_addr"));
                } else {
                    eprintln!("[{}] proxy error: {}", json_str(&body, "proxy_name"), err);
                }
            }
            b'r' => {
                let cfg = cfg.clone();
                let rid = run_id.clone();
                let mux = mux.clone();
                std::thread::spawn(move || handle_work(cfg, rid, key, mux));
            }
            b'4' => {} // pong
            _ => eprintln!("unknown control msg type {}", typ as char),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = if args.len() > 2 && args[1] == "-c" { args[2].clone() }
        else { args.get(1).cloned().unwrap_or_else(|| "/var/etc/frp/frpc.conf".into()) };
    let cfg = Arc::new(parse_cfg(&path).unwrap_or_else(|e| { eprintln!("config {}: {}", path, e); std::process::exit(1); }));
    if cfg.addr.is_empty() || cfg.proxies.is_empty() {
        eprintln!("config: missing server_addr or proxies");
        std::process::exit(1);
    }
    eprintln!("frpc-rust -> {}:{} proxies={}", cfg.addr, cfg.port, cfg.proxies.len());
    let run_id = md5_hex(&rand_iv())[..16].to_string();
    let mut backoff = 1u64;
    loop {
        match session(&cfg, &run_id) {
            Ok(()) => {}
            Err(e) => eprintln!("session ended: {}, reconnect in {}s", e, backoff),
        }
        std::thread::sleep(Duration::from_secs(backoff));
        backoff = std::cmp::min(backoff * 2, 30);
    }
}
