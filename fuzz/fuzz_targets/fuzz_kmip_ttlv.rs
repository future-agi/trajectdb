#![no_main]
use libfuzzer_sys::fuzz_target;

use trajectdb::security::enterprise::{
    KmipTtlvItem, KMIP_TAG_BATCH_ITEM, KMIP_TAG_RESPONSE_PAYLOAD, KMIP_TAG_RESULT_STATUS,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(item) = KmipTtlvItem::decode(data) {
        let _ = item.as_structure();
        let _ = item.find_child(KMIP_TAG_BATCH_ITEM);
        let _ = item.find_child(KMIP_TAG_RESULT_STATUS);
        let _ = item.find_child(KMIP_TAG_RESPONSE_PAYLOAD);
        // Any validly decoded TTLV item must re-encode and re-decode cleanly without panicking
        if let Ok(reencoded) = item.encode() {
            let _ = KmipTtlvItem::decode(&reencoded);
        }
    }
});
