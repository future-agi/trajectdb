#![no_main]
use libfuzzer_sys::fuzz_target;
use trajectdb::codec::protobuf::ProtoReader;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = trajectdb::codec::json::parse(s);
    }
    let _ = trajectdb::codec::lz4::decompress_bounded(data, 64 * 1024);

    let mut reader = ProtoReader::new(data);
    while let Ok(Some((_field, wire))) = reader.read_tag() {
        if reader.skip(wire).is_err() {
            break;
        }
    }
});
