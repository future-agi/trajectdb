//! Non-ASCII CAST target types (e.g. `VARIANT(é)`) must not panic the
//! ClickHouse Native TCP connection thread on byte-index slicing.

use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra163_{}_{}",
        tag,
        trajectdb::model::ids::SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

struct ChTcpConn {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    used_rev: u64,
}

impl ChTcpConn {
    fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).expect("connect ch tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);

        let rev = 54405u64;
        write_varint(&mut writer, 0).unwrap();
        write_ch_string(&mut writer, "tra163-ch").unwrap();
        write_varint(&mut writer, 24).unwrap();
        write_varint(&mut writer, 8).unwrap();
        write_varint(&mut writer, rev).unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "").unwrap();
        writer.flush().unwrap();

        let pkt = read_varint(&mut reader).unwrap();
        assert_eq!(pkt, 0, "expected Server::Hello");
        let _ = read_ch_string(&mut reader, 4096).unwrap();
        let _ = read_varint(&mut reader).unwrap();
        let _ = read_varint(&mut reader).unwrap();
        let srev = read_varint(&mut reader).unwrap();
        let used_rev = rev.min(srev);
        if used_rev >= 54058 {
            let _ = read_ch_string(&mut reader, 4096).unwrap();
        }
        if used_rev >= 54372 {
            let _ = read_ch_string(&mut reader, 4096).unwrap();
        }
        if used_rev >= 54401 {
            let _ = read_varint(&mut reader).unwrap();
        }
        Self {
            reader,
            writer,
            used_rev,
        }
    }

    fn query(&mut self, sql: &str) -> Result<(), (i32, String)> {
        write_varint(&mut self.writer, 1).unwrap();
        write_ch_string(&mut self.writer, "tra163-q").unwrap();
        self.writer.write_all(&[1u8]).unwrap();
        write_ch_string(&mut self.writer, "tester").unwrap();
        write_ch_string(&mut self.writer, "tra163-q").unwrap();
        write_ch_string(&mut self.writer, "127.0.0.1:0").unwrap();
        self.writer.write_all(&[1u8]).unwrap();
        write_ch_string(&mut self.writer, "tra163").unwrap();
        write_ch_string(&mut self.writer, "tra163").unwrap();
        write_ch_string(&mut self.writer, "tra163-ch").unwrap();
        write_varint(&mut self.writer, 24).unwrap();
        write_varint(&mut self.writer, 8).unwrap();
        write_varint(&mut self.writer, self.used_rev).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        if self.used_rev >= 54401 {
            write_varint(&mut self.writer, 0).unwrap();
        }
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 2).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_ch_string(&mut self.writer, sql).unwrap();
        write_varint(&mut self.writer, 2).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        self.writer.flush().unwrap();

        loop {
            let p = read_varint(&mut self.reader).expect("read packet on live connection");
            match p {
                2 => {
                    let mut cbuf = [0u8; 4];
                    self.reader.read_exact(&mut cbuf).unwrap();
                    let code = i32::from_le_bytes(cbuf);
                    let _name = read_ch_string(&mut self.reader, 4096).unwrap();
                    let msg = read_ch_string(&mut self.reader, 8192).unwrap();
                    let _stack = read_ch_string(&mut self.reader, 16384).unwrap();
                    let mut has_nested = [0u8; 1];
                    let _ = self.reader.read_exact(&mut has_nested);
                    return Err((code, msg));
                }
                5 => return Ok(()),
                1 => {
                    let _tmp = read_ch_string(&mut self.reader, 4096).unwrap();
                    loop {
                        let f = read_varint(&mut self.reader).unwrap();
                        if f == 0 {
                            break;
                        }
                        match f {
                            1 => {
                                let mut b = [0u8; 1];
                                self.reader.read_exact(&mut b).unwrap();
                            }
                            2 => {
                                let mut b = [0u8; 4];
                                self.reader.read_exact(&mut b).unwrap();
                            }
                            _ => break,
                        }
                    }
                    let ncols = read_varint(&mut self.reader).unwrap() as usize;
                    let nrows = read_varint(&mut self.reader).unwrap() as usize;
                    for _ in 0..ncols {
                        let _cname = read_ch_string(&mut self.reader, 4096).unwrap();
                        let ctype = read_ch_string(&mut self.reader, 4096).unwrap();
                        for _ in 0..nrows {
                            match ctype.as_str() {
                                "Int64" | "UInt64" | "Float64" => {
                                    let mut b = [0u8; 8];
                                    self.reader.read_exact(&mut b).unwrap();
                                }
                                "Int32" | "UInt32" | "Float32" => {
                                    let mut b = [0u8; 4];
                                    self.reader.read_exact(&mut b).unwrap();
                                }
                                "Int8" | "UInt8" | "Bool" => {
                                    let mut b = [0u8; 1];
                                    self.reader.read_exact(&mut b).unwrap();
                                }
                                _ => {
                                    let _ = read_ch_string(&mut self.reader, 65536).unwrap();
                                }
                            }
                        }
                    }
                }
                3 => {
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    if self.used_rev >= 54420 {
                        let _ = read_varint(&mut self.reader).unwrap();
                        let _ = read_varint(&mut self.reader).unwrap();
                    }
                }
                6 => {
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    let mut b = [0u8; 1];
                    self.reader.read_exact(&mut b).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    self.reader.read_exact(&mut b).unwrap();
                }
                _ => return Ok(()),
            }
        }
    }
}

#[test]
fn test_native_tcp_non_ascii_cast_type_no_panic() {
    let dir = make_temp_dir("cast");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let mut conn = ChTcpConn::connect(tcp.addr);

    // 1. Exact reproducer followed by SELECT 1 on the same connection
    let _ = conn.query("SELECT CAST(1, 'VARIANT(é)') AS x");
    conn.query("SELECT 1").expect("SELECT 1 after VARIANT(é)");

    // 2. Fuzz wrappers x padding (0..=12) x multibyte chars
    let wrappers = [
        "Variant",
        "VARIANT",
        "Object",
        "OBJECT",
        "JSON",
        "Dynamic",
        "DYNAMIC",
        "Nullable",
        "NULLABLE",
        "LowCardinality",
        "LOWCARDINALITY",
    ];
    let mbs = ["é", "€", "😀"];
    for w in wrappers {
        for pad_len in 0..=12 {
            let pad = "X".repeat(pad_len);
            for mb in mbs {
                let sql = format!("SELECT CAST(1, '{w}({pad}{mb})') AS x");
                let _ = conn.query(&sql);
                conn.query("SELECT 1")
                    .unwrap_or_else(|e| panic!("SELECT 1 failed after {sql}: {e:?}"));
            }
        }
    }
}
