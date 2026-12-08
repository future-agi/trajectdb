#![no_main]
use std::collections::BTreeMap;
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use trajectdb::server::clickhouse_tcp::{
    clickhouse_cityhash128, decode_clickhouse_lz4_frame, decode_raw_client_block_for_fuzz,
    parse_iso8601_timestamp_ns, read_ch_bytes, read_ch_string, read_varint,
    substitute_clickhouse_params, ChType, SERVER_TCP_PROTOCOL_VERSION,
};

fuzz_target!(|data: &[u8]| {
    // 1. CityHash128 & ClickHouse Native LZ4 compressed block frame decoder
    let _ = clickhouse_cityhash128(data);
    let _ = decode_clickhouse_lz4_frame(data, 64 * 1024);

    // 2. Raw Client::Data Native TCP block decoder across uncompressed & LZ4-compressed modes
    let _ = decode_raw_client_block_for_fuzz(data, SERVER_TCP_PROTOCOL_VERSION, false, 64 * 1024);
    let _ = decode_raw_client_block_for_fuzz(data, SERVER_TCP_PROTOCOL_VERSION, true, 64 * 1024);
    let _ = decode_raw_client_block_for_fuzz(data, 54429, false, 64 * 1024);

    // 3. Wire LEB128 varint, length-prefixed byte slice, and UTF-8 string readers
    let mut cur = Cursor::new(data);
    let _ = read_varint(&mut cur);
    let mut cur2 = Cursor::new(data);
    let _ = read_ch_bytes(&mut cur2, 4096);
    let mut cur3 = Cursor::new(data);
    let _ = read_ch_string(&mut cur3, 4096);

    // 4. ClickHouse recursive type parser, ISO-8601 timestamp parser & named param substitution
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = ChType::parse(s);
        let _ = parse_iso8601_timestamp_ns(s);
        let mut params = BTreeMap::new();
        params.insert("x".to_string(), "123".to_string());
        params.insert("name".to_string(), "agent'0".to_string());
        let _ = substitute_clickhouse_params(s, &params);
    }
});
