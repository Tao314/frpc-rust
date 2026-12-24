// Minimal yamux client (hashicorp/yamux + fatedier fork compatible).
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};

const FLAG_SYN: u16 = 0x1;
const FLAG_ACK: u16 = 0x2;
const FLAG_FIN: u16 = 0x4;
const FLAG_RST: u16 = 0x8;
const INITIAL_WINDOW: i64 = 256 * 1024;

type Window = Arc<(Mutex<i64>, Condvar)>;

pub struct Session {
    writer: Mutex<TcpStream>,
    shutdown_conn: TcpStream,
    streams: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
    windows: Mutex<HashMap<u32, Window>>,
    next_id: AtomicU32,
}

fn frame(typ: u8, flags: u16, id: u32, len: u32) -> [u8; 12] {
    let mut h = [0u8; 12];
    h[1] = typ;
    h[2..4].copy_from_slice(&flags.to_be_bytes());
    h[4..8].copy_from_slice(&id.to_be_bytes());
    h[8..12].copy_from_slice(&len.to_be_bytes());
    h
}

impl Session {
    pub fn new(mut conn: TcpStream) -> Arc<Self> {
        let writer_conn = conn.try_clone().expect("clone");
        let shutdown_conn = conn.try_clone().expect("clone");
        let session = Arc::new(Session {
            writer: Mutex::new(writer_conn),
            shutdown_conn,
            streams: Mutex::new(HashMap::new()),
            windows: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
        });
        let s = session.clone();
        std::thread::spawn(move || {
            let mut hdr = [0u8; 12];
            loop {
                if conn.read_exact(&mut hdr).is_err() { break; }
                let typ = hdr[1];
                let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
                let id = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
                let len = u32::from_be_bytes(hdr[8..12].try_into().unwrap()) as usize;
                match typ {
                    0 => { // data
                        if len > 16 * 1024 * 1024 { break; }
                        let mut body = vec![0u8; len];
                        if len > 0 && conn.read_exact(&mut body).is_err() { break; }
                        if let Some(tx) = s.streams.lock().unwrap().get(&id) {
                            if !body.is_empty() { let _ = tx.send(body); }
                        }
                        if flags & (FLAG_FIN | FLAG_RST) != 0 {
                            s.streams.lock().unwrap().remove(&id);
                        }
                    }
                    1 => { // window update
                        if let Some(w) = s.windows.lock().unwrap().get(&id).cloned() {
                            let (lock, cv) = &*w;
                            *lock.lock().unwrap() += len as i64;
                            cv.notify_all();
                        }
                        if flags & (FLAG_FIN | FLAG_RST) != 0 {
                            s.streams.lock().unwrap().remove(&id);
                        }
                    }
                    2 => { // ping
                        if flags & FLAG_SYN != 0 {
                            s.write_raw(&frame(2, FLAG_ACK, 0, len as u32), &[]);
                        }
                    }
                    3 => break, // go away
                    _ => break,
                }
            }
            s.streams.lock().unwrap().clear();
            // wake window waiters
            for w in s.windows.lock().unwrap().values() {
                let (lock, cv) = &**w;
                *lock.lock().unwrap() = -1;
                cv.notify_all();
            }
        });
        session
    }

    /// Force-close the underlying TCP connection. Used by the control
    /// watchdog when the peer has gone silent (half-open connection):
    /// this unblocks the reader thread and every stream read/write.
    pub fn shutdown(&self) {
        let _ = self.shutdown_conn.shutdown(std::net::Shutdown::Both);
    }

    fn write_raw(&self, hdr: &[u8], body: &[u8]) {
        let mut w = self.writer.lock().unwrap();
        let _ = w.write_all(hdr);
        if !body.is_empty() { let _ = w.write_all(body); }
        let _ = w.flush();
    }

    pub fn open_stream(self: &Arc<Self>) -> io::Result<Stream> {
        let id = self.next_id.fetch_add(2, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        self.streams.lock().unwrap().insert(id, tx);
        let window: Window = Arc::new((Mutex::new(INITIAL_WINDOW), Condvar::new()));
        self.windows.lock().unwrap().insert(id, window.clone());
        // SYN with window update announcing extra window beyond initial? frp fork
        // uses MaxStreamWindowSize 6MB: announce delta.
        let delta = 6 * 1024 * 1024 - INITIAL_WINDOW as u32;
        self.write_raw(&frame(1, FLAG_SYN, id, delta), &[]);
        Ok(Stream {
            id,
            session: self.clone(),
            rx: Arc::new(Mutex::new(rx)),
            buf: Arc::new(Mutex::new(VecDeque::new())),
            window,
            read_since_update: Arc::new(Mutex::new(0usize)),
        })
    }
}

#[derive(Clone)]
pub struct Stream {
    id: u32,
    session: Arc<Session>,
    rx: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    buf: Arc<Mutex<VecDeque<u8>>>,
    window: Window,
    read_since_update: Arc<Mutex<usize>>,
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut buf = self.buf.lock().unwrap();
        if buf.is_empty() {
            drop(buf);
            let data = {
                let rx = self.rx.lock().unwrap();
                rx.recv()
            };
            match data {
                Ok(d) => { buf = self.buf.lock().unwrap(); buf.extend(d); }
                Err(_) => return Ok(0),
            }
        }
        let n = std::cmp::min(out.len(), buf.len());
        for slot in out[..n].iter_mut() { *slot = buf.pop_front().unwrap(); }
        drop(buf);
        let mut since = self.read_since_update.lock().unwrap();
        *since += n;
        if *since >= 128 * 1024 {
            let delta = *since as u32;
            *since = 0;
            drop(since);
            self.session.write_raw(&frame(1, 0, self.id, delta), &[]);
        }
        Ok(n)
    }
}

impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() { return Ok(0); }
        let chunk_len;
        {
            let (lock, cv) = &*self.window;
            let mut win = lock.lock().unwrap();
            while *win == 0 {
                win = cv.wait(win).unwrap();
            }
            if *win < 0 { return Err(io::Error::new(io::ErrorKind::BrokenPipe, "yamux closed")); }
            chunk_len = std::cmp::min(data.len(), std::cmp::min(*win as usize, 32 * 1024));
            *win -= chunk_len as i64;
        }
        let hdr = frame(0, 0, self.id, chunk_len as u32);
        let mut w = self.session.writer.lock().unwrap();
        w.write_all(&hdr)?;
        w.write_all(&data[..chunk_len])?;
        w.flush()?;
        Ok(chunk_len)
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

impl Stream {
    pub fn close_write(&self) {
        self.session.write_raw(&frame(0, FLAG_FIN, self.id, 0), &[]);
    }
}
