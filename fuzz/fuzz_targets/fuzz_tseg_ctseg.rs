#![no_main]
use std::path::PathBuf;
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use trajectdb::codec::columnar::{
    decode_f64_column, decode_f64_column_compressed, decode_i64_column, decode_i64_column_as_u8,
    decode_string_column, decode_string_column_dict, decode_u64_column, decode_u64_column_rle,
};
use trajectdb::codec::compress::{
    decompress_adaptive, delta_rans_decode, lz_rans_decode, rans_decode, rle_decode,
    zstd_decompress_bounded,
};
use trajectdb::codec::fsst::{decode_fsst_string_block, FsstBlock, FsstTable};
use trajectdb::codec::lz4::decompress_bounded;
use trajectdb::codec::varint::{bitunpack_u32_fast, bitunpack_u64_fast, decode_i64, decode_u64};
use trajectdb::storage::columnar_seg::{ColumnarSegment, SegmentZoneMap};
use trajectdb::storage::deletion_vec::DeletionVector;
use trajectdb::storage::fst_index::{decode_for_postings, SegmentFstIndex};
use trajectdb::storage::learned_index::PgmIndex;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

const MAX_DECODED_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    // 1. In-memory `.tseg` footer + section offset + zonemap parser
    let store = Arc::new(InMemoryObjectStore::new());
    if store.put("fuzz.tseg", data).is_ok() {
        let _ = ColumnarSegment::open_remote(
            PathBuf::from("/nonexistent/fuzz.tseg"),
            "fuzz.tseg".to_string(),
            data.len() as u64,
            store,
            None,
        );
    }

    // 2. `.tseg` / `.ctseg` metadata sidecars: ZoneMap, FST index, DeletionVector, PGM learned index
    let _ = SegmentZoneMap::decode(data);
    let _ = SegmentFstIndex::from_bytes(data.to_vec());
    let _ = DeletionVector::decode(data);
    let _ = PgmIndex::from_bytes(data);

    // 3. Columnar integer, ALP/Chimp128 float, FSST/Dictionary string, and RLE decoders
    let _ = decode_i64_column(data);
    let _ = decode_i64_column_as_u8(data);
    let _ = decode_u64_column(data);
    let _ = decode_u64_column_rle(data);
    let _ = decode_f64_column(data);
    let _ = decode_f64_column_compressed(data);
    let _ = decode_string_column(data);
    let _ = decode_string_column_dict(data);

    // 4. FSST symbol table & zero-copy compressed string block decoders
    let mut pos = 0usize;
    if let Ok(tbl) = FsstTable::deserialize(data, &mut pos) {
        let _ = tbl.decompress_str(&data[pos..], MAX_DECODED_BYTES);
    }
    if let Ok(blk) = FsstBlock::parse(data) {
        let _ = blk.decode_all(MAX_DECODED_BYTES);
    }
    let _ = decode_fsst_string_block(data, MAX_DECODED_BYTES);

    // 5. BP128 / Bitpacking, Varint, FOR postings, Adaptive/LZ4/Zstd/rANS codecs
    let mut vpos = 0usize;
    let _ = decode_u64(data, &mut vpos);
    let mut ipos = 0usize;
    let _ = decode_i64(data, &mut ipos);
    if data.len() >= 2 {
        let bw64 = data[0] % 65;
        let bw32 = data[0] % 33;
        let count = (data[1] as usize).min(256);
        let payload = &data[2..];
        let _ = bitunpack_u64_fast(payload, bw64, count);
        let _ = bitunpack_u32_fast(payload, bw32, count);
        let orig_len = ((data[0] as usize) | ((data[1] as usize) << 4)).min(4096);
        let _ = rle_decode(payload, orig_len);
        let _ = rans_decode(payload, orig_len);
        let _ = lz_rans_decode(payload, orig_len);
        let _ = delta_rans_decode(payload, orig_len);
    }
    let _ = decompress_adaptive(data, MAX_DECODED_BYTES);
    let _ = decompress_bounded(data, MAX_DECODED_BYTES);
    let _ = zstd_decompress_bounded(data, MAX_DECODED_BYTES);
    let _ = decode_for_postings(data, 4096);
});
