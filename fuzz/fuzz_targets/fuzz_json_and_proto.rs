#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = trajectdb::codec::json::parse(s);
    }
    let _ = trajectdb::codec::lz4::decompress(data, 64 * 1024);
    let _ = trajectdb::codec::protobuf::read_fields(data);
});
