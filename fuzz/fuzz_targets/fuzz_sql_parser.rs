#![no_main]
use libfuzzer_sys::fuzz_target;

use trajectdb::query::lexer::tokenize_query;
use trajectdb::query::parser::parse_query;
use trajectdb::security::bind_prepared_params;
use trajectdb::storage::trajectory::TrajectoryPattern;

fuzz_target!(|data: &[u8]| {
    // 1. Valid UTF-8 SQL/ATQL lexical, parsing, parameter-binding, and trajectory pattern paths
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = tokenize_query(s);
        let _ = parse_query(s);
        let _ = TrajectoryPattern::parse(s);
        let params = [
            "42".to_string(),
            "'o''reilly'".to_string(),
            "NULL".to_string(),
            "3.14159".to_string(),
        ];
        if let Ok(bound) = bind_prepared_params(s, &params) {
            let _ = parse_query(&bound);
        }
    }

    // 2. Lossy UTF-8 path (simulating raw network buffers decoded via String::from_utf8_lossy)
    let lossy = String::from_utf8_lossy(data);
    let _ = tokenize_query(&lossy);
    let _ = parse_query(&lossy);
});
