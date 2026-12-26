use super::dict_filter::dict_fdbp_exact_matched_rows;
use super::distinct_topk::STR_DISTINCT_PIGEONHOLE_STEP1_EXECUTIONS;
use super::super::*;

fn accel_temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_columnar_accel_{}_{}_{}",
        tag,
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn make_events_schema(name: &str) -> CustomTableSchema {
    let cols = vec![
        CustomColDef::new("zone_id", CustomColType::Int32),
        CustomColDef::new("account_id", CustomColType::Int64),
        CustomColDef::new("category_id", CustomColType::Int32),
        CustomColDef::new("width", CustomColType::Int32),
        CustomColDef::new("provider_id", CustomColType::Int32),
        CustomColDef::new("client_ip", CustomColType::Int32),
        CustomColDef::new("event_ts", CustomColType::Int64),
        CustomColDef::new("query_text", CustomColType::String),
        CustomColDef::new("title", CustomColType::String),
        CustomColDef::new("url", CustomColType::String),
        CustomColDef::new("referrer", CustomColType::String),
        CustomColDef::new("tenant_id", CustomColType::Int32),
        CustomColDef::new("source_id", CustomColType::Int32),
        CustomColDef::new("is_refresh", CustomColType::Int32),
    ];
    CustomTableSchema::new(name, cols, CustomTableEngine::MergeTree, vec![])
}

fn row_map(pairs: &[(&str, JsonValue)]) -> CustomRow {
    let mut m = CustomRow::new();
    for (k, v) in pairs {
        m.insert((*k).to_string(), v.clone());
    }
    m
}

/// Unit test for `dict_fdbp_match_bitset` & `dict_fdbp_exact_matched_rows` testing BOTH
/// fallback (`dict_entry_counts = None`, `trigram_candidate_chunk_mask = u64::MAX`) AND
/// populated FDBP header metadata (`Some(counts)` & selective chunk bloom).
#[test]
fn test_dict_fdbp_trigram_bitset_and_cost_counts() {
    let dict_strs: Vec<&[u8]> = vec![
        b"",
        b"https://alpha.example.com/home",
        b"https://beta.example.com/search",
        b"https://docs.google.com/sheet",
        b"https://mail.google.com/inbox",
        b"https://news.example.org/google-review",
        b"https://shop.example.net/cart",
        b"https://www.Google.com/maps",
    ];
    let counts: Vec<u32> = vec![500, 100, 80, 12, 8, 5, 200, 3];
    let dummy_bp_bytes = encode_bp128_u64(&[0u64; 8]);
    let bp_view = Bp128View::from_bytes(&dummy_bp_bytes).unwrap();

    let base_parsed = ParsedDictStrFdbp {
        lex_sorted: true,
        null_bm: None,
        dict: dict_strs.clone(),
        raw_body: &[],
        dict_ranges: None,
        tile_minmax: Arc::new(vec![(0, 7)]),
        dict_counts: None,
        trigram_idx: None,
        ids: bp_view.clone(),
    };
    let accel_parsed = ParsedDictStrFdbp {
        lex_sorted: true,
        null_bm: None,
        dict: dict_strs.clone(),
        raw_body: &[],
        dict_ranges: None,
        tile_minmax: Arc::new(vec![(0, 7)]),
        dict_counts: Some(Arc::new(counts.clone())),
        trigram_idx: Some(Arc::new(FdbpTrigramIndex::from_dict_for_test(&dict_strs))),
        ids: bp_view,
    };

    // Positive LIKE '%google%' (case-sensitive)
    let like_cs = [CompiledPredOp::Like(CompiledLike::compile(
        "%google%", false, false,
    ))];
    let (b1, bnd1, _, e1) = dict_fdbp_match_bitset(&base_parsed, &like_cs, false);
    let (b2, bnd2, _, e2) = dict_fdbp_match_bitset(&accel_parsed, &like_cs, false);
    assert!(!e1);
    assert_eq!(e1, e2);
    assert_eq!(b1, b2);
    assert_eq!(bnd1, bnd2);
    let bits = b2.unwrap();
    assert!(dict_bitset_test(&bits, 3));
    assert!(dict_bitset_test(&bits, 4));
    assert!(dict_bitset_test(&bits, 5));
    assert!(!dict_bitset_test(&bits, 7)); // 'Google' != 'google' CS
    assert_eq!(dict_fdbp_exact_matched_rows(&base_parsed, &like_cs), None);
    assert_eq!(
        dict_fdbp_exact_matched_rows(&accel_parsed, &like_cs),
        Some(12 + 8 + 5)
    );

    // Negated NOT LIKE '%.google.%'
    let not_like = [CompiledPredOp::Like(CompiledLike::compile(
        "%.google.%",
        false,
        true,
    ))];
    let (nb1, _, _, ne1) = dict_fdbp_match_bitset(&base_parsed, &not_like, false);
    let (nb2, _, _, ne2) = dict_fdbp_match_bitset(&accel_parsed, &not_like, false);
    assert!(!ne1);
    assert!(!ne2);
    assert_eq!(nb1, nb2);
    let nbits = nb2.unwrap();
    assert!(dict_bitset_test(&nbits, 0));
    assert!(dict_bitset_test(&nbits, 5)); // '/google-review' has no '.google.'
    assert!(!dict_bitset_test(&nbits, 3)); // docs.google.com
    assert!(!dict_bitset_test(&nbits, 4)); // mail.google.com
    assert_eq!(
        dict_fdbp_exact_matched_rows(&accel_parsed, &not_like),
        Some(500 + 100 + 80 + 5 + 200 + 3)
    );

    // Impossible needle -> 0 candidate chunks -> immediate always_false!
    let miss = [CompiledPredOp::Like(CompiledLike::compile(
        "%zzzzz%", false, false,
    ))];
    let (_, _, _, miss_e) = dict_fdbp_match_bitset(&accel_parsed, &miss, false);
    assert!(miss_e);
    assert_eq!(dict_fdbp_exact_matched_rows(&accel_parsed, &miss), Some(0));
}

/// Multi-segment exactness test for upper-bound `COUNT(DISTINCT)` Top-K pruning,
/// explicitly exercising:
/// - High-frequency key with LOW distinct count (1 unique account_id repeated 100 times)
/// - Lower-frequency key with HIGH distinct count (must trigger multi-round expansion!)
/// - Exact ties at rank `K` with deterministic tie-breaker!
#[test]
fn test_upper_bound_count_distinct_exact_multi_round_and_ties() {
    let dir = accel_temp_dir("events_cd");
    let store = CustomTableStore::open(&dir).unwrap();
    store.create_table(make_events_schema("events_cd"), false).unwrap();

    // Build 4 segments (~1000 rows):
    // - Zone 1 / "spam": 200 rows, ONLY 1 distinct account_id (high freq, tiny distinct!)
    // - Zone 2 / "bot": 150 rows, ONLY 2 distinct account_ids
    // - Zones 10..=59 / "k10".."k59": 50 groups with varying counts & distincts:
    //   - Zone 55 / "k55": 14 rows, 14 distinct account_ids (lower freq than 10..54, highest distinct!)
    //   - Zone 56 / "k56": 12 rows, 12 distinct account_ids (tie at K=3!)
    //   - Zone 57 / "k57": 12 rows, 12 distinct account_ids (tie at K=3!)
    //   - Zone 58 / "k58": 13 rows, 13 distinct account_ids
    //   - Zones 10..=54: 20 rows each, only 3 distinct account_ids each!
    let mut all_rows: Vec<CustomRow> = Vec::new();
    for i in 0..200 {
        all_rows.push(row_map(&[
            ("zone_id", JsonValue::Int(1)),
            ("account_id", JsonValue::Int(9999)),
            ("category_id", JsonValue::Int(1)),
            ("width", JsonValue::Int(1000)),
            ("provider_id", JsonValue::Int(1)),
            ("client_ip", JsonValue::Int(10)),
            ("event_ts", JsonValue::Int(1000 + i)),
            ("query_text", JsonValue::String("spam".into())),
            ("title", JsonValue::String("t".into())),
            ("url", JsonValue::String("u".into())),
            ("referrer", JsonValue::String("".into())),
            ("tenant_id", JsonValue::Int(1)),
            ("source_id", JsonValue::Int(0)),
            ("is_refresh", JsonValue::Int(0)),
        ]));
    }
    for i in 0..150 {
        all_rows.push(row_map(&[
            ("zone_id", JsonValue::Int(2)),
            ("account_id", JsonValue::Int(8000 + (i % 2))),
            ("category_id", JsonValue::Int(2)),
            ("width", JsonValue::Int(1200)),
            ("provider_id", JsonValue::Int(1)),
            ("client_ip", JsonValue::Int(20)),
            ("event_ts", JsonValue::Int(2000 + i)),
            ("query_text", JsonValue::String("bot".into())),
            ("title", JsonValue::String("t".into())),
            ("url", JsonValue::String("u".into())),
            ("referrer", JsonValue::String("".into())),
            ("tenant_id", JsonValue::Int(1)),
            ("source_id", JsonValue::Int(0)),
            ("is_refresh", JsonValue::Int(0)),
        ]));
    }
    for g in 10..=54 {
        for j in 0..20 {
            all_rows.push(row_map(&[
                ("zone_id", JsonValue::Int(g)),
                ("account_id", JsonValue::Int(g * 100 + (j % 3))),
                ("category_id", JsonValue::Int(1)),
                ("width", JsonValue::Int(800)),
                ("provider_id", JsonValue::Int(1)),
                ("client_ip", JsonValue::Int(30)),
                ("event_ts", JsonValue::Int(3000 + j)),
                ("query_text", JsonValue::String(format!("k{g}"))),
                ("title", JsonValue::String("t".into())),
                ("url", JsonValue::String("u".into())),
                ("referrer", JsonValue::String("".into())),
                ("tenant_id", JsonValue::Int(1)),
                ("source_id", JsonValue::Int(0)),
                ("is_refresh", JsonValue::Int(0)),
            ]));
        }
    }
    for &(g, distinct_n) in &[(55i64, 14i64), (56, 12), (57, 12), (58, 13)] {
        for j in 0..distinct_n {
            all_rows.push(row_map(&[
                ("zone_id", JsonValue::Int(g)),
                ("account_id", JsonValue::Int(50_000 + g * 100 + j)),
                ("category_id", JsonValue::Int(3)),
                ("width", JsonValue::Int(1920)),
                ("provider_id", JsonValue::Int(1)),
                ("client_ip", JsonValue::Int(40)),
                ("event_ts", JsonValue::Int(4000 + j)),
                ("query_text", JsonValue::String(format!("k{g}"))),
                ("title", JsonValue::String("t".into())),
                ("url", JsonValue::String("u".into())),
                ("referrer", JsonValue::String("".into())),
                ("tenant_id", JsonValue::Int(1)),
                ("source_id", JsonValue::Int(0)),
                ("is_refresh", JsonValue::Int(0)),
            ]));
        }
    }
    // Add empty query_text rows to verify `WHERE query_text <> ''` exclusion.
    for j in 0..30 {
        all_rows.push(row_map(&[
            ("zone_id", JsonValue::Int(99)),
            ("account_id", JsonValue::Int(90_000 + j)),
            ("category_id", JsonValue::Int(0)),
            ("width", JsonValue::Int(640)),
            ("provider_id", JsonValue::Int(1)),
            ("client_ip", JsonValue::Int(50)),
            ("event_ts", JsonValue::Int(5000 + j)),
            ("query_text", JsonValue::String(String::new())),
            ("title", JsonValue::String("t".into())),
            ("url", JsonValue::String("u".into())),
            ("referrer", JsonValue::String("".into())),
            ("tenant_id", JsonValue::Int(1)),
            ("source_id", JsonValue::Int(0)),
            ("is_refresh", JsonValue::Int(0)),
        ]));
    }

    // Insert in chunks to force multiple immutable `.ctseg` segments.
    for chunk in all_rows.chunks(256) {
        store.insert_rows("events_cd", chunk.to_vec()).unwrap();
        store.flush_table("events_cd").unwrap();
    }

    // shape: zone_id, COUNT(DISTINCT account_id) ORDER BY u DESC, zone_id ASC LIMIT 4
    let tk_int_dist = CtAggTopK {
        limit: 4,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
        ],
    };
    let int_dist_res = store
        .aggregate_columnar_fast_multi_topk(
            "events_cd",
            false,
            &[],
            &["zone_id".to_string()],
            &[CustomFastAgg::CountDistinctCol("account_id".into())],
            Some(&tk_int_dist),
        )
        .unwrap()
        .unwrap();
    // Zone 99 has 30 distinct, 55 has 14, 58 has 13, 56 & 57 tie at 12 (56 wins tie-break!).
    assert_eq!(
        int_dist_res,
        vec![
            (vec![JsonValue::Int(99)], vec![JsonValue::Int(30)]),
            (vec![JsonValue::Int(55)], vec![JsonValue::Int(14)]),
            (vec![JsonValue::Int(58)], vec![JsonValue::Int(13)]),
            (vec![JsonValue::Int(56)], vec![JsonValue::Int(12)]),
        ]
    );

    // shape: zone_id, SUM, COUNT(*), AVG, COUNT(DISTINCT account_id)
    let tk_int_multi = CtAggTopK {
        limit: 3,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 3,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
        ],
    };
    let int_multi_res = store
        .aggregate_columnar_fast_multi_topk(
            "events_cd",
            false,
            &[],
            &["zone_id".to_string()],
            &[
                CustomFastAgg::SumCol("category_id".into()),
                CustomFastAgg::CountStar,
                CustomFastAgg::AvgCol("width".into()),
                CustomFastAgg::CountDistinctCol("account_id".into()),
            ],
            Some(&tk_int_multi),
        )
        .unwrap()
        .unwrap();
    assert_eq!(int_multi_res.len(), 3);
    assert_eq!(int_multi_res[0].0, vec![JsonValue::Int(99)]);
    assert_eq!(int_multi_res[0].1[1], JsonValue::Int(30));
    assert_eq!(int_multi_res[0].1[3], JsonValue::Int(30));
    assert_eq!(int_multi_res[1].0, vec![JsonValue::Int(55)]);
    assert_eq!(int_multi_res[1].1[0], JsonValue::Int(42));
    assert_eq!(int_multi_res[1].1[1], JsonValue::Int(14));
    assert_eq!(int_multi_res[1].1[3], JsonValue::Int(14));

    // shape: query_text, COUNT(DISTINCT account_id) WHERE query_text <> '' ORDER BY u DESC, query_text ASC LIMIT 4
    let tk_str_dist = CtAggTopK {
        limit: 4,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
        ],
    };
    let str_dist_res = store
        .aggregate_columnar_fast_multi_topk(
            "events_cd",
            false,
            &[CtColPred::NotEqStr("query_text".into(), String::new())],
            &["query_text".to_string()],
            &[CustomFastAgg::CountDistinctCol("account_id".into())],
            Some(&tk_str_dist),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        str_dist_res,
        vec![
            (vec![JsonValue::String("k55".into())], vec![JsonValue::Int(14)]),
            (vec![JsonValue::String("k58".into())], vec![JsonValue::Int(13)]),
            (vec![JsonValue::String("k56".into())], vec![JsonValue::Int(12)]),
            (vec![JsonValue::String("k57".into())], vec![JsonValue::Int(12)]),
        ]
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Multi-segment exactness test for Zone-Map-Sorted Bounded-Wave Top-K,
/// testing ASC & DESC, early segment pruning, LIKE on DictStrFdbp, and exact parity.
#[test]
fn test_zone_map_wave_topk_exact_asc_desc_and_pruning() {
    let dir = accel_temp_dir("events_wave");
    let store = CustomTableStore::open(&dir).unwrap();
    store.create_table(make_events_schema("events_wave"), false).unwrap();

    // Create 10 segments with disjoint event_ts ranges [seg*1000 .. seg*1000 + 255]
    // so wave 0 establishes a tight cutoff and prunes later segments with 0 I/O!
    let mut expected_like: Vec<(i64, String)> = Vec::new();
    for seg_i in 0..10i64 {
        let mut batch = Vec::with_capacity(200);
        for j in 0..200i64 {
            let et = seg_i * 1000 + (199 - j); // descending inside segment
            let is_google = (j % 37) == 0;
            let url = if is_google {
                format!("https://www.google.com/s?seg={seg_i}&j={j}")
            } else {
                format!("https://example.org/p/{seg_i}/{j}")
            };
            if is_google {
                expected_like.push((et, url.clone()));
            }
            let sp = if (j % 5) == 0 {
                format!("phrase_{}", j % 7)
            } else {
                String::new()
            };
            batch.push(row_map(&[
                ("zone_id", JsonValue::Int(1)),
                ("account_id", JsonValue::Int(seg_i * 1000 + j)),
                ("category_id", JsonValue::Int(0)),
                ("width", JsonValue::Int(1920)),
                ("provider_id", JsonValue::Int(1)),
                ("client_ip", JsonValue::Int(100)),
                ("event_ts", JsonValue::Int(et)),
                ("query_text", JsonValue::String(sp)),
                ("title", JsonValue::String("page".into())),
                ("url", JsonValue::String(url)),
                ("referrer", JsonValue::String("".into())),
                ("tenant_id", JsonValue::Int(62)),
                ("source_id", JsonValue::Int(0)),
                ("is_refresh", JsonValue::Int(0)),
            ]));
        }
        store.insert_rows("events_wave", batch).unwrap();
        store.flush_table("events_wave").unwrap();
    }

    // ASC Top-5 WHERE URL LIKE '%google%'
    let asc_rows = store
        .read_rows_filtered_topk(
            "events_wave",
            false,
            &[CtColPred::Like {
                col: "url".into(),
                pattern: "%google%".into(),
                case_insensitive: false,
                negated: false,
            }],
            None,
            "event_ts",
            false,
            5,
        )
        .unwrap();
    expected_like.sort_by_key(|&(et, _)| et);
    assert_eq!(asc_rows.len(), 5);
    for (i, r) in asc_rows.iter().enumerate() {
        assert_eq!(r["event_ts"], JsonValue::Int(expected_like[i].0));
        assert_eq!(r["url"], JsonValue::String(expected_like[i].1.clone()));
    }

    // DESC Top-5 WHERE URL LIKE '%google%'
    let desc_rows = store
        .read_rows_filtered_topk(
            "events_wave",
            false,
            &[CtColPred::Like {
                col: "url".into(),
                pattern: "%google%".into(),
                case_insensitive: false,
                negated: false,
            }],
            None,
            "event_ts",
            true,
            5,
        )
        .unwrap();
    expected_like.sort_by_key(|a| std::cmp::Reverse(a.0));
    assert_eq!(desc_rows.len(), 5);
    for (i, r) in desc_rows.iter().enumerate() {
        assert_eq!(r["event_ts"], JsonValue::Int(expected_like[i].0));
        assert_eq!(r["url"], JsonValue::String(expected_like[i].1.clone()));
    }

    // shape: query_text WHERE query_text <> '' ORDER BY event_ts ASC LIMIT 5
    let wave_not_empty_res = store
        .read_rows_filtered_topk(
            "events_wave",
            false,
            &[CtColPred::NotEqStr("query_text".into(), String::new())],
            Some(&["query_text".to_string(), "event_ts".to_string()]),
            "event_ts",
            false,
            5,
        )
        .unwrap();
    assert_eq!(wave_not_empty_res.len(), 5);
    for r in &wave_not_empty_res {
        assert_ne!(r["query_text"], JsonValue::String(String::new()));
    }
    assert!(wave_not_empty_res[0]["event_ts"].as_i64().unwrap() <= wave_not_empty_res[4]["event_ts"].as_i64().unwrap());
    let _ = fs::remove_dir_all(&dir);
}

/// Multi-segment exactness test for Sorted-Run 1-Int Threshold Merge,
/// `code != 0` Filtered `(Int, DictStr)` Top-K dict-code
/// `LIKE`/`NOT LIKE`, and dict-code multi-key `GROUP BY`.
#[test]
fn test_sorted_run_threshold_merge_and_filtered_dict_group_by_exact() {
    let dir = accel_temp_dir("events_sr");
    let store = CustomTableStore::open(&dir).unwrap();
    store.create_table(make_events_schema("events_sr"), false).unwrap();

    let mut rows = Vec::new();
    for seg_i in 0..4i64 {
        // Heavy account_ids with long sorted runs + many singletons!
        for _ in 0..40 {
            rows.push(row_map(&[
                ("zone_id", JsonValue::Int(1)),
                ("account_id", JsonValue::Int(777)),
                ("category_id", JsonValue::Int(0)),
                ("width", JsonValue::Int(1920)),
                ("provider_id", JsonValue::Int(0)),
                ("client_ip", JsonValue::Int(111)),
                ("event_ts", JsonValue::Int(1000 + seg_i)),
                ("query_text", JsonValue::String("rust db".into())),
                ("title", JsonValue::String("Google News".into())),
                ("url", JsonValue::String("https://example.org/google".into())),
                ("referrer", JsonValue::String("https://ref.example.com".into())),
                ("tenant_id", JsonValue::Int(62)),
                ("source_id", JsonValue::Int(-1)),
                ("is_refresh", JsonValue::Int(0)),
            ]));
        }
        for _ in 0..25 {
            rows.push(row_map(&[
                ("zone_id", JsonValue::Int(1)),
                ("account_id", JsonValue::Int(888)),
                ("category_id", JsonValue::Int(0)),
                ("width", JsonValue::Int(1280)),
                ("provider_id", JsonValue::Int(2)),
                ("client_ip", JsonValue::Int(222)),
                ("event_ts", JsonValue::Int(2000 + seg_i)),
                ("query_text", JsonValue::String("analytics".into())),
                ("title", JsonValue::String("Google Cloud".into())),
                ("url", JsonValue::String("https://docs.google.com/a".into())),
                ("referrer", JsonValue::String("https://other.ref".into())),
                ("tenant_id", JsonValue::Int(62)),
                ("source_id", JsonValue::Int(6)),
                ("is_refresh", JsonValue::Int(0)),
            ]));
        }
        // Many singleton account_ids + empty query_texts
        for j in 0..180i64 {
            rows.push(row_map(&[
                ("zone_id", JsonValue::Int(2)),
                ("account_id", JsonValue::Int(10_000 + seg_i * 1000 + j)),
                ("category_id", JsonValue::Int(1)),
                ("width", JsonValue::Int(800)),
                ("provider_id", JsonValue::Int(3)),
                ("client_ip", JsonValue::Int(3000 + j)),
                ("event_ts", JsonValue::Int(3000 + j)),
                ("query_text", JsonValue::String(String::new())),
                ("title", JsonValue::String("Other".into())),
                ("url", JsonValue::String("https://plain.example.net".into())),
                ("referrer", JsonValue::String("".into())),
                ("tenant_id", JsonValue::Int(99)),
                ("source_id", JsonValue::Int(1)),
                ("is_refresh", JsonValue::Int(0)),
            ]));
        }
    }
    for chunk in rows.chunks(245) {
        store.insert_rows("events_sr", chunk.to_vec()).unwrap();
        store.flush_table("events_sr").unwrap();
    }

    // shape: account_id, COUNT(*) ORDER BY c DESC, account_id ASC LIMIT 3
    let tk_desc = CtAggTopK {
        limit: 3,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
        ],
    };
    let int_cnt_res = store
        .aggregate_columnar_fast_multi_topk(
            "events_sr",
            false,
            &[],
            &["account_id".to_string()],
            &[CustomFastAgg::CountStar],
            Some(&tk_desc),
        )
        .unwrap()
        .unwrap();
    assert_eq!(int_cnt_res[0], (vec![JsonValue::Int(777)], vec![JsonValue::Int(160)]));
    assert_eq!(int_cnt_res[1], (vec![JsonValue::Int(888)], vec![JsonValue::Int(100)]));

    // shape: account_id, query_text, COUNT(*) WHERE query_text <> '' ORDER BY c DESC LIMIT 3
    let int_str_cnt_res = store
        .aggregate_columnar_fast_multi_topk(
            "events_sr",
            false,
            &[CtColPred::NotEqStr("query_text".into(), String::new())],
            &["account_id".to_string(), "query_text".to_string()],
            &[CustomFastAgg::CountStar],
            Some(&tk_desc),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        int_str_cnt_res,
        vec![
            (
                vec![JsonValue::Int(777), JsonValue::String("rust db".into())],
                vec![JsonValue::Int(160)]
            ),
            (
                vec![JsonValue::Int(888), JsonValue::String("analytics".into())],
                vec![JsonValue::Int(100)]
            ),
        ]
    );

    // shape: Title LIKE '%Google%' AND URL NOT LIKE '%.google.%' AND query_text <> ''
    let like_agg_res = store
        .aggregate_columnar_fast_multi_topk(
            "events_sr",
            false,
            &[
                CtColPred::Like {
                    col: "title".into(),
                    pattern: "%Google%".into(),
                    case_insensitive: false,
                    negated: false,
                },
                CtColPred::Like {
                    col: "url".into(),
                    pattern: "%.google.%".into(),
                    case_insensitive: false,
                    negated: true,
                },
                CtColPred::NotEqStr("query_text".into(), String::new()),
            ],
            &["query_text".to_string()],
            &[
                CustomFastAgg::MinCol("url".into()),
                CustomFastAgg::MinCol("title".into()),
                CustomFastAgg::CountStar,
                CustomFastAgg::CountDistinctCol("account_id".into()),
            ],
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(like_agg_res.len(), 1);
    assert_eq!(like_agg_res[0].0, vec![JsonValue::String("rust db".into())]);
    assert_eq!(like_agg_res[0].1[2], JsonValue::Int(160));
    assert_eq!(like_agg_res[0].1[3], JsonValue::Int(1));

    // shape: 3 ints + CaseWhenIntEqAnd + URL + COUNT(*) WHERE tenant_id = 62
    let dict_gb_res = store
        .aggregate_columnar_fast_keys_topk(
            "events_sr",
            false,
            &[
                CtColPred::EqNum("tenant_id".into(), 62.0),
                CtColPred::EqNum("is_refresh".into(), 0.0),
            ],
            &[
                CustomGroupKey::Column("source_id".into()),
                CustomGroupKey::Column("provider_id".into()),
                CustomGroupKey::Column("category_id".into()),
                CustomGroupKey::CaseWhenIntEqAnd {
                    conds: vec![
                        ("provider_id".into(), 0),
                        ("category_id".into(), 0),
                    ],
                    then_col: "referrer".into(),
                    else_val: String::new(),
                },
                CustomGroupKey::Column("url".into()),
            ],
            &[CustomFastAgg::CountStar],
            Some(&tk_desc),
        )
        .unwrap()
        .unwrap();
    assert_eq!(dict_gb_res.len(), 2);
    assert_eq!(
        dict_gb_res[0],
        (
            vec![
                JsonValue::Int(-1),
                JsonValue::Int(0),
                JsonValue::Int(0),
                JsonValue::String("https://ref.example.com".into()),
                JsonValue::String("https://example.org/google".into()),
            ],
            vec![JsonValue::Int(160)],
        )
    );
    assert_eq!(
        dict_gb_res[1],
        (
            vec![
                JsonValue::Int(6),
                JsonValue::Int(2),
                JsonValue::Int(0),
                JsonValue::String(String::new()),
                JsonValue::String("https://docs.google.com/a".into()),
            ],
            vec![JsonValue::Int(100)],
        )
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Randomized multi-segment brute-force parity test covering ALL 4 accelerators
/// (Upper-Bound COUNT(DISTINCT), Zone-Map Wave Top-K with overlapping ranges,
/// Sorted-Run Threshold Merge with missing-segment finalist refinement, `code != 0`
/// late materialization dict LIKE/NOT LIKE, and dict-code).
#[test]
fn test_randomized_multi_seg_brute_force_exact_parity() {
    let dir = accel_temp_dir("hits_rand_parity");
    let store = CustomTableStore::open(&dir).unwrap();
    store
        .create_table(make_events_schema("events_rand"), false)
        .unwrap();

    // Deterministic xorshift64 PRNG so tests are 100% reproducible.
    let mut rng: u64 = 0x5EED_C11C_B30C_A001;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let phrases = [
        "",
        "",
        "",
        "",
        "",
        "rust",
        "analytics",
        "google",
        "analytics",
        "trajectdb",
        "vector",
        "sql",
    ];
    let titles = [
        "Home",
        "Google Search",
        "Google Maps",
        "Docs",
        "News",
        "Blog",
    ];
    let urls = [
        "https://example.org/home",
        "https://example.org/google-tips",
        "https://www.google.com/search",
        "https://docs.google.com/doc",
        "https://news.example.net/article",
        "https://shop.example.com/google",
    ];

    struct RawRec {
        region: i64,
        uid: i64,
        adv: i64,
        res_w: i64,
        se_id: i64,
        cip: i64,
        etime: i64,
        phrase: String,
        title: String,
        url: String,
        referer: String,
        counter: i64,
        tsrc: i64,
        is_ref: i64,
    }

    let mut all_recs: Vec<RawRec> = Vec::new();
    for seg_i in 0..6i64 {
        let mut seg_rows = Vec::with_capacity(320);
        for j in 0..320i64 {
            let r = next_u64();
            // Skewed zone_id & account_id with sorted runs + occasional rare-in-seg heavy key
            let region = if (r & 7) == 0 {
                (r % 5) as i64
            } else {
                (r % 80) as i64
            };
            let uid = if j < 30 && seg_i % 2 == 0 {
                // Heavy key present heavily in even segments, absent/rare in odd segments -> exercises finalist refinement!
                42
            } else if (r & 3) == 0 {
                (r % 25) as i64
            } else {
                1000 + (r % 500) as i64
            };
            let adv = (r % 4) as i64;
            let res_w = 800 + ((r % 5) as i64) * 200;
            let se_id = (r % 3) as i64;
            let cip = if j < 25 && seg_i < 3 {
                999
            } else {
                (r % 150) as i64
            };
            let etime = (seg_i * 500) + ((r % 1200) as i64); // overlapping event_ts!
            let phrase = phrases[(r as usize) % phrases.len()].to_string();
            let title = titles[((r >> 8) as usize) % titles.len()].to_string();
            let url = urls[((r >> 16) as usize) % urls.len()].to_string();
            let referer = if (r & 1) == 0 {
                "https://ref.example.org".to_string()
            } else {
                String::new()
            };
            let counter = if (r % 3) == 0 { 62 } else { 10 };
            let tsrc = ((r % 3) as i64) - 1;
            let is_ref = ((r >> 4) & 1) as i64;

            seg_rows.push(row_map(&[
                ("zone_id", JsonValue::Int(region)),
                ("account_id", JsonValue::Int(uid)),
                ("category_id", JsonValue::Int(adv)),
                ("width", JsonValue::Int(res_w)),
                ("provider_id", JsonValue::Int(se_id)),
                ("client_ip", JsonValue::Int(cip)),
                ("event_ts", JsonValue::Int(etime)),
                ("query_text", JsonValue::String(phrase.clone())),
                ("title", JsonValue::String(title.clone())),
                ("url", JsonValue::String(url.clone())),
                ("referrer", JsonValue::String(referer.clone())),
                ("tenant_id", JsonValue::Int(counter)),
                ("source_id", JsonValue::Int(tsrc)),
                ("is_refresh", JsonValue::Int(is_ref)),
            ]));
            all_recs.push(RawRec {
                region,
                uid,
                adv,
                res_w,
                se_id,
                cip,
                etime,
                phrase,
                title,
                url,
                referer,
                counter,
                tsrc,
                is_ref,
            });
        }
        store.insert_rows("events_rand", seg_rows).unwrap();
        store.flush_table("events_rand").unwrap();
    }

    // 1. brute-force parity: zone_id, COUNT(DISTINCT account_id) ORDER BY u DESC, zone_id ASC LIMIT 7
    let mut bf_int_dist: HashMap<i64, HashSet<i64>> = HashMap::new();
    for rec in &all_recs {
        bf_int_dist.entry(rec.region).or_default().insert(rec.uid);
    }
    let mut exp_int_dist: Vec<(i64, i64)> = bf_int_dist
        .into_iter()
        .map(|(k, s)| (k, s.len() as i64))
        .collect();
    exp_int_dist.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    exp_int_dist.truncate(7);
    let tk7_desc_asc = CtAggTopK {
        limit: 7,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
        ],
    };
    let got_int_dist = store
        .aggregate_columnar_fast_multi_topk(
            "events_rand",
            false,
            &[],
            &["zone_id".into()],
            &[CustomFastAgg::CountDistinctCol("account_id".into())],
            Some(&tk7_desc_asc),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        got_int_dist,
        exp_int_dist
            .into_iter()
            .map(|(k, c)| (vec![JsonValue::Int(k)], vec![JsonValue::Int(c)]))
            .collect::<Vec<_>>()
    );

    // 2. brute-force parity: query_text, COUNT(DISTINCT account_id) WHERE query_text <> ''
    let mut bf_str_dist: HashMap<String, HashSet<i64>> = HashMap::new();
    for rec in &all_recs {
        if !rec.phrase.is_empty() {
            bf_str_dist
                .entry(rec.phrase.clone())
                .or_default()
                .insert(rec.uid);
        }
    }
    let mut exp_str_dist: Vec<(String, i64)> = bf_str_dist
        .into_iter()
        .map(|(k, s)| (k, s.len() as i64))
        .collect();
    exp_str_dist.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    exp_str_dist.truncate(5);
    let tk5_desc_asc = CtAggTopK {
        limit: 5,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
        ],
    };
    let got_str_dist = store
        .aggregate_columnar_fast_multi_topk(
            "events_rand",
            false,
            &[CtColPred::NotEqStr("query_text".into(), String::new())],
            &["query_text".into()],
            &[CustomFastAgg::CountDistinctCol("account_id".into())],
            Some(&tk5_desc_asc),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        got_str_dist,
        exp_str_dist
            .into_iter()
            .map(|(k, c)| (vec![JsonValue::String(k)], vec![JsonValue::Int(c)]))
            .collect::<Vec<_>>()
    );

    // 3. brute-force parity: account_id, COUNT(*) ORDER BY c DESC, account_id ASC LIMIT 7
    let mut bf_int_cnt: HashMap<i64, i64> = HashMap::new();
    for rec in &all_recs {
        *bf_int_cnt.entry(rec.uid).or_insert(0) += 1;
    }
    let mut exp_int_cnt: Vec<(i64, i64)> = bf_int_cnt.into_iter().collect();
    exp_int_cnt.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    exp_int_cnt.truncate(7);
    let got_int_cnt = store
        .aggregate_columnar_fast_multi_topk(
            "events_rand",
            false,
            &[],
            &["account_id".into()],
            &[CustomFastAgg::CountStar],
            Some(&tk7_desc_asc),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        got_int_cnt,
        exp_int_cnt
            .into_iter()
            .map(|(k, c)| (vec![JsonValue::Int(k)], vec![JsonValue::Int(c)]))
            .collect::<Vec<_>>()
    );

    // 4. brute-force parity: SELECT * WHERE URL LIKE '%google%' ORDER BY event_ts ASC LIMIT 8
    let mut exp_wave_like: Vec<i64> = all_recs
        .iter()
        .filter(|r| r.url.contains("google"))
        .map(|r| r.etime)
        .collect();
    exp_wave_like.sort_unstable();
    exp_wave_like.truncate(8);
    let got_wave_like = store
        .read_rows_filtered_topk(
            "events_rand",
            false,
            &[CtColPred::Like {
                col: "url".into(),
                pattern: "%google%".into(),
                case_insensitive: false,
                negated: false,
            }],
            None,
            "event_ts",
            false,
            8,
        )
        .unwrap();
    assert_eq!(
        got_wave_like
            .iter()
            .map(|r| r["event_ts"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        exp_wave_like
    );

    // 5. brute-force parity: engine_id, client_ip, COUNT(*), SUM(IsRefresh), AVG
    //    WHERE query_text <> '' ORDER BY c DESC, engine_id ASC, client_ip ASC LIMIT 6
    let mut bf_two_int: HashMap<(i64, i64), (i64, i64, i64)> = HashMap::new();
    for rec in &all_recs {
        if !rec.phrase.is_empty() {
            let e = bf_two_int.entry((rec.se_id, rec.cip)).or_insert((0, 0, 0));
            e.0 += 1;
            e.1 += rec.is_ref;
            e.2 += rec.res_w;
        }
    }
    let mut exp_two_int: Vec<_> = bf_two_int.into_iter().collect();
    exp_two_int.sort_by(|a, b| {
        b.1.0
            .cmp(&a.1.0)
            .then_with(|| a.0.0.cmp(&b.0.0))
            .then_with(|| a.0.1.cmp(&b.0.1))
    });
    exp_two_int.truncate(6);
    let tk6_two_int = CtAggTopK {
        limit: 6,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 1,
                desc: false,
            },
        ],
    };
    let got_two_int = store
        .aggregate_columnar_fast_multi_topk(
            "events_rand",
            false,
            &[CtColPred::NotEqStr("query_text".into(), String::new())],
            &["provider_id".into(), "client_ip".into()],
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::SumCol("is_refresh".into()),
                CustomFastAgg::AvgCol("width".into()),
            ],
            Some(&tk6_two_int),
        )
        .unwrap()
        .unwrap();
    assert_eq!(got_two_int.len(), exp_two_int.len());
    for (got, ((se, cip), (cnt, sref, sw))) in got_two_int.iter().zip(exp_two_int) {
        assert_eq!(got.0, vec![JsonValue::Int(se), JsonValue::Int(cip)]);
        assert_eq!(got.1[0], JsonValue::Int(cnt));
        assert_eq!(got.1[1], JsonValue::Int(sref));
        let got_avg = got.1[2].as_f64().unwrap();
        let exp_avg = (sw as f64) / (cnt as f64);
        assert!((got_avg - exp_avg).abs() < 1e-9);
    }

    // 6. brute-force parity: Title LIKE '%Google%' AND URL NOT LIKE '%.google.%' AND query_text <> ''
    let mut bf_like_agg: HashMap<String, (String, String, i64, HashSet<i64>)> = HashMap::new();
    for rec in &all_recs {
        if rec.title.contains("Google")
            && !rec.url.contains(".google.")
            && !rec.phrase.is_empty()
        {
            let e = bf_like_agg
                .entry(rec.phrase.clone())
                .or_insert_with(|| (rec.url.clone(), rec.title.clone(), 0, HashSet::new()));
            if rec.url < e.0 {
                e.0 = rec.url.clone();
            }
            if rec.title < e.1 {
                e.1 = rec.title.clone();
            }
            e.2 += 1;
            e.3.insert(rec.uid);
        }
    }
    let mut got_like_agg = store
        .aggregate_columnar_fast_multi_topk(
            "events_rand",
            false,
            &[
                CtColPred::Like {
                    col: "title".into(),
                    pattern: "%Google%".into(),
                    case_insensitive: false,
                    negated: false,
                },
                CtColPred::Like {
                    col: "url".into(),
                    pattern: "%.google.%".into(),
                    case_insensitive: false,
                    negated: true,
                },
                CtColPred::NotEqStr("query_text".into(), String::new()),
            ],
            &["query_text".into()],
            &[
                CustomFastAgg::MinCol("url".into()),
                CustomFastAgg::MinCol("title".into()),
                CustomFastAgg::CountStar,
                CustomFastAgg::CountDistinctCol("account_id".into()),
            ],
            None,
        )
        .unwrap()
        .unwrap();
    got_like_agg.sort_by(|a, b| a.0[0].as_str().cmp(&b.0[0].as_str()));
    let mut exp_like_agg: Vec<_> = bf_like_agg.into_iter().collect();
    exp_like_agg.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(got_like_agg.len(), exp_like_agg.len());
    for (g, (sp, (mu, mt, c, u))) in got_like_agg.iter().zip(exp_like_agg) {
        assert_eq!(g.0, vec![JsonValue::String(sp)]);
        assert_eq!(
            g.1,
            vec![
                JsonValue::String(mu),
                JsonValue::String(mt),
                JsonValue::Int(c),
                JsonValue::Int(u.len() as i64),
            ]
        );
    }

    // 7. brute-force parity: 3 ints + CaseWhenIntEqAnd + URL WHERE tenant_id = 62 AND IsRefresh = 0
    let mut bf_dict_gb: HashMap<(i64, i64, i64, String, String), i64> = HashMap::new();
    for rec in &all_recs {
        if rec.counter == 62 && rec.is_ref == 0 {
            let src = if rec.se_id == 0 && rec.adv == 0 {
                rec.referer.clone()
            } else {
                String::new()
            };
            *bf_dict_gb
                .entry((rec.tsrc, rec.se_id, rec.adv, src, rec.url.clone()))
                .or_insert(0) += 1;
        }
    }
    let got_dict_gb = store
        .aggregate_columnar_fast_keys_topk(
            "events_rand",
            false,
            &[
                CtColPred::EqNum("tenant_id".into(), 62.0),
                CtColPred::EqNum("is_refresh".into(), 0.0),
            ],
            &[
                CustomGroupKey::Column("source_id".into()),
                CustomGroupKey::Column("provider_id".into()),
                CustomGroupKey::Column("category_id".into()),
                CustomGroupKey::CaseWhenIntEqAnd {
                    conds: vec![
                        ("provider_id".into(), 0),
                        ("category_id".into(), 0),
                    ],
                    then_col: "referrer".into(),
                    else_val: String::new(),
                },
                CustomGroupKey::Column("url".into()),
            ],
            &[CustomFastAgg::CountStar],
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(got_dict_gb.len(), bf_dict_gb.len());
    for (gk, av) in got_dict_gb {
        let key = (
            gk[0].as_i64().unwrap(),
            gk[1].as_i64().unwrap(),
            gk[2].as_i64().unwrap(),
            gk[3].as_str().unwrap().to_string(),
            gk[4].as_str().unwrap().to_string(),
        );
        assert_eq!(av[0], JsonValue::Int(bf_dict_gb[&key]));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_scaled_bp128_event_time_zone_map_wave_topk_and_cold_header_only() {
    // Explicit correctness test for `INT64_BP128` GCD `scale = 1_000_000_000`
    // (nanosecond timestamps) inside `try_zone_map_wave_topk`
    // AND cold `read_dict_str_fdbp_header_only` Step 1 in
    let dir = accel_temp_dir("scaled_event_time_wave_topk");
    let store = CustomTableStore::open(&dir).unwrap();
    let schema = CustomTableSchema::new(
        "scaled_events",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("event_time", CustomColType::DateTime(None)),
            CustomColDef::new("phrase", CustomColType::String),
            CustomColDef::new("uid", CustomColType::Int64),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();

    let mut expected_all: Vec<(i64, i64, String, i64)> = Vec::new();
    // 4 segments with timestamps all exact multiples of 1_000_000_000 (1e9 ns -> GCD scale = 1e9!)
    for seg_i in 0..4usize {
        let mut batch = Vec::with_capacity(600);
        for j in 0..600usize {
            let id = (seg_i * 1000 + j) as i64;
            // Distinct nanosecond timestamps across segments with overlapping & monotonic ranges
            let ts_sec = 1_372_636_800i64 + (seg_i as i64) * 500 + (j as i64) * 3;
            let ts_ns = ts_sec * 1_000_000_000i64;
            let phrase = if j < 60 {
                String::new()
            } else if j % 7 == 0 {
                format!("hot-needle-{}", j % 5)
            } else {
                format!("other-term-{}-{}", seg_i, j % 40)
            };
            let uid = ((seg_i * 100 + (j % 37)) as i64) * 1_000_000_000i64;
            expected_all.push((id, ts_ns, phrase.clone(), uid));
            let mut row = CustomRow::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("event_time".into(), JsonValue::Int(ts_ns));
            row.insert("phrase".into(), JsonValue::String(phrase));
            row.insert("uid".into(), JsonValue::Int(uid));
            batch.push(row);
        }
        store.insert_rows("scaled_events", batch).unwrap();
        store.flush_table("scaled_events").unwrap();
    }

    // Verify `event_time` actually encoded with `scale == 1_000_000_000` on disk!
    {
        let guard = store.tables.get("scaled_events").unwrap();
        let ts_cid = guard.schema.columns[1].col_id;
        let seg0 = &guard.segments[0];
        let mut rdr = seg0.open_reader().unwrap();
        let mut raw_map = HashMap::new();
        read_ctseg_raw_blocks_selective(
            &mut rdr,
            seg0,
            &[ts_cid],
            None,
            seg0.row_count as usize,
            &mut raw_map,
            &guard.schema,
            None,
            None,
        )
        .unwrap();
        let view = CtBlockView::parse(&raw_map[&ts_cid], seg0.row_count as usize)
            .unwrap()
            .unwrap();
        let CtBlockView::Int64Bp128(p) = view else {
            panic!("expected Int64Bp128 for event_time");
        };
        assert_eq!(
            p.scale, 1_000_000_000,
            "event_time must use 1e9 GCD scaling on disk"
        );
    }

    // 1. Test `try_zone_map_wave_topk` ASC and DESC with LIKE predicate on scaled `event_time`!
    let like_pred = [CtColPred::Like {
        col: "phrase".into(),
        pattern: "%hot-needle%".into(),
        case_insensitive: false,
        negated: false,
    }];
    let mut matching: Vec<(i64, i64, String, i64)> = expected_all
        .iter()
        .filter(|(_, _, s, _)| s.contains("hot-needle"))
        .cloned()
        .collect();

    // ASC LIMIT 10
    matching.sort_by_key(|r| (r.1, r.0));
    let asc_rows = store
        .read_rows_filtered_topk(
            "scaled_events",
            false,
            &like_pred,
            None,
            "event_time",
            false,
            10,
        )
        .unwrap();
    let asc_ts: Vec<i64> = asc_rows
        .iter()
        .map(|r| r.get("event_time").unwrap().as_i64().unwrap())
        .collect();
    let exp_asc_ts: Vec<i64> = matching.iter().take(10).map(|r| r.1).collect();
    assert_eq!(
        asc_ts, exp_asc_ts,
        "scaled event_time ASC wave Top-K mismatch"
    );

    // DESC LIMIT 10
    matching.sort_by_key(|r| (std::cmp::Reverse(r.1), std::cmp::Reverse(r.0)));
    let desc_rows = store
        .read_rows_filtered_topk(
            "scaled_events",
            false,
            &like_pred,
            None,
            "event_time",
            true,
            10,
        )
        .unwrap();
    let desc_ts: Vec<i64> = desc_rows
        .iter()
        .map(|r| r.get("event_time").unwrap().as_i64().unwrap())
        .collect();
    let exp_desc_ts: Vec<i64> = matching.iter().take(10).map(|r| r.1).collect();
    assert_eq!(
        desc_ts, exp_desc_ts,
        "scaled event_time DESC wave Top-K mismatch"
    );

    // 2. Test (`GROUP BY phrase COUNT(DISTINCT uid) ORDER BY COUNT(DISTINCT uid) DESC LIMIT 5`)
    //    with BOTH scaled `uid` (`1e9`) and Compact V2 `phrase` header-only Step 1!
    let mut bf_str_dist: HashMap<String, HashSet<i64>> = HashMap::new();
    for (_, _, p, u) in &expected_all {
        if !p.is_empty() {
            bf_str_dist.entry(p.clone()).or_default().insert(*u);
        }
    }
    let mut exp_str_dist: Vec<(String, i64)> = bf_str_dist
        .into_iter()
        .map(|(k, s)| (k, s.len() as i64))
        .collect();
    exp_str_dist.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    exp_str_dist.truncate(5);

    let tk_str_dist = CtAggTopK {
        limit: 5,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
        ],
    };
    let got_str_dist = store
        .aggregate_columnar_fast_multi_topk(
            "scaled_events",
            false,
            &[CtColPred::NotEqStr("phrase".into(), String::new())],
            &["phrase".into()],
            &[CustomFastAgg::CountDistinctCol("uid".into())],
            Some(&tk_str_dist),
        )
        .unwrap()
        .unwrap();
    let got_str_dist_pairs: Vec<(String, i64)> = got_str_dist
        .into_iter()
        .map(|(gk, av)| {
            (
                gk[0].as_str().unwrap().to_string(),
                av[0].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(got_str_dist_pairs, exp_str_dist, "scaled uid + V2 header distinct mismatch");

    let _ = fs::remove_dir_all(&dir);
}

/// Parity test for parallel tiled zero-alloc dict-code `GROUP BY`.
/// Exercises:
/// 1. Single matching segment (`tenant_id = 62`) -> Fast Path A zero-string-hashing Top-K over
///    `u32` dict codes, including `CaseWhenIntEqAnd` `else_bytes == ""` colliding with `dict[0] == ""`.
/// 2. Two matching segments (`tenant_id = 63`) -> Fast Path B borrowed `&[u8]`
///    32-shard parallel merge + pre-`JsonValue` Top-K.
/// 3. Mixed encoding (`tenant_id = 64`: 1 `DICT_STR_FDBP` + 1 non-dict `STR_TILED_ZSTD`) ->
///    fallback to `FlatMultiIntStrCountMap` with exact parity.
#[test]
fn test_parallel_tiled_dict_codes_single_multi_and_mixed_parity() {
    let dir = accel_temp_dir("dict_codes_group_by_parity");
    let store = CustomTableStore::open(&dir).unwrap();
    store
        .create_table(make_events_schema("events_dict_gb"), false)
        .unwrap();

    type GroupRec = (i64, i64, i64, i64, i64, String, String);
    let mut all_recs: Vec<GroupRec> = Vec::new();

    // Seg 0: tenant_id = 62 (ONLY seg 0 has tenant_id = 62 -> single matching segment!)
    let mut seg0 = Vec::new();
    for i in 0..320i64 {
        let tsrc = (i % 3) - 1;
        let seng = if i % 2 == 0 { 0 } else { 2 };
        let aeng = 0;
        let is_ref = if i % 10 == 0 { 1 } else { 0 };
        let referer = match i % 4 {
            0 => String::new(),
            1 => "https://ref-a.example.org".to_string(),
            2 => "https://ref-b.example.org".to_string(),
            _ => "https://ref-c.example.org".to_string(),
        };
        let url = format!("https://site.example.org/p/{}", i % 12);
        all_recs.push((62, is_ref, tsrc, seng, aeng, referer.clone(), url.clone()));
        seg0.push(row_map(&[
            ("zone_id", JsonValue::Int(1)),
            ("account_id", JsonValue::Int(i)),
            ("category_id", JsonValue::Int(aeng)),
            ("width", JsonValue::Int(1920)),
            ("provider_id", JsonValue::Int(seng)),
            ("client_ip", JsonValue::Int(1)),
            ("event_ts", JsonValue::Int(1000 + i)),
            ("query_text", JsonValue::String(String::new())),
            ("title", JsonValue::String("t".into())),
            ("url", JsonValue::String(url)),
            ("referrer", JsonValue::String(referer)),
            ("tenant_id", JsonValue::Int(62)),
            ("source_id", JsonValue::Int(tsrc)),
            ("is_refresh", JsonValue::Int(is_ref)),
        ]));
    }
    store.insert_rows("events_dict_gb", seg0).unwrap();
    store.flush_table("events_dict_gb").unwrap();

    // Seg 1 & Seg 2: BOTH have tenant_id = 63 (dict-encoded -> multi-seg Fast Path B!)
    for seg_k in 0..2i64 {
        let mut seg = Vec::new();
        for i in 0..240i64 {
            let tsrc = (i % 2) - 1;
            let seng = if i % 3 == 0 { 0 } else { 1 };
            let aeng = 0;
            let is_ref = if i % 8 == 0 { 1 } else { 0 };
            let referer = if i % 5 == 0 {
                String::new()
            } else {
                format!("https://multi-ref-{}.example.org", (i + seg_k) % 6)
            };
            let url = format!("https://multi.example.org/item/{}", i % 10);
            all_recs.push((63, is_ref, tsrc, seng, aeng, referer.clone(), url.clone()));
            seg.push(row_map(&[
                ("zone_id", JsonValue::Int(2)),
                ("account_id", JsonValue::Int(i)),
                ("category_id", JsonValue::Int(aeng)),
                ("width", JsonValue::Int(1280)),
                ("provider_id", JsonValue::Int(seng)),
                ("client_ip", JsonValue::Int(2)),
                ("event_ts", JsonValue::Int(2000 + i)),
                ("query_text", JsonValue::String(String::new())),
                ("title", JsonValue::String("t".into())),
                ("url", JsonValue::String(url)),
                ("referrer", JsonValue::String(referer)),
                ("tenant_id", JsonValue::Int(63)),
                ("source_id", JsonValue::Int(tsrc)),
                ("is_refresh", JsonValue::Int(is_ref)),
            ]));
        }
        store.insert_rows("events_dict_gb", seg).unwrap();
        store.flush_table("events_dict_gb").unwrap();
    }

    // Seg 3 (dict) & Seg 4 (>80% unique URLs -> non-dict fallback): BOTH have tenant_id = 64!
    for seg_k in 0..2i64 {
        let mut seg = Vec::new();
        for i in 0..220i64 {
            let tsrc = 1;
            let seng = 0;
            let aeng = 0;
            let is_ref = 0;
            let referer = if seg_k == 1 && i >= 40 {
                format!("https://uniq-ref-{i}.example.net/path/{i}")
            } else {
                "https://shared-ref.example.net".to_string()
            };
            let url = if seg_k == 1 && i >= 40 {
                format!("https://uniq-url-{i}.example.net/item/{i}")
            } else {
                format!("https://shared-url.example.net/p/{}", i % 5)
            };
            all_recs.push((64, is_ref, tsrc, seng, aeng, referer.clone(), url.clone()));
            seg.push(row_map(&[
                ("zone_id", JsonValue::Int(3)),
                ("account_id", JsonValue::Int(i)),
                ("category_id", JsonValue::Int(aeng)),
                ("width", JsonValue::Int(1440)),
                ("provider_id", JsonValue::Int(seng)),
                ("client_ip", JsonValue::Int(3)),
                ("event_ts", JsonValue::Int(3000 + i)),
                ("query_text", JsonValue::String(String::new())),
                ("title", JsonValue::String("t".into())),
                ("url", JsonValue::String(url)),
                ("referrer", JsonValue::String(referer)),
                ("tenant_id", JsonValue::Int(64)),
                ("source_id", JsonValue::Int(tsrc)),
                ("is_refresh", JsonValue::Int(is_ref)),
            ]));
        }
        store.insert_rows("events_dict_gb", seg).unwrap();
        store.flush_table("events_dict_gb").unwrap();
    }

    let gkeys = [
        CustomGroupKey::Column("source_id".into()),
        CustomGroupKey::Column("provider_id".into()),
        CustomGroupKey::Column("category_id".into()),
        CustomGroupKey::CaseWhenIntEqAnd {
            conds: vec![
                ("provider_id".into(), 0),
                ("category_id".into(), 0),
            ],
            then_col: "referrer".into(),
            else_val: String::new(),
        },
        CustomGroupKey::Column("url".into()),
    ];
    let tk = CtAggTopK {
        limit: 12,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 1,
                desc: false,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 3,
                desc: false,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 4,
                desc: false,
            },
        ],
    };

    for cid in [62i64, 63i64, 64i64] {
        type GroupKey = (i64, i64, i64, String, String);
        let mut bf: HashMap<GroupKey, i64> = HashMap::new();
        for &(c, is_ref, tsrc, seng, aeng, ref r, ref u) in &all_recs {
            if c == cid && is_ref == 0 {
                let src = if seng == 0 && aeng == 0 {
                    r.clone()
                } else {
                    String::new()
                };
                *bf.entry((tsrc, seng, aeng, src, u.clone())).or_insert(0) += 1;
            }
        }
        let mut exp: Vec<(GroupKey, i64)> = bf.into_iter().collect();
        exp.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.0.0.cmp(&b.0.0))
                .then_with(|| a.0.1.cmp(&b.0.1))
                .then_with(|| a.0.3.cmp(&b.0.3))
                .then_with(|| a.0.4.cmp(&b.0.4))
        });
        exp.truncate(12);

        let got = store
            .aggregate_columnar_fast_keys_topk(
                "events_dict_gb",
                false,
                &[
                    CtColPred::EqNum("tenant_id".into(), cid as f64),
                    CtColPred::EqNum("is_refresh".into(), 0.0),
                ],
                &gkeys,
                &[CustomFastAgg::CountStar],
                Some(&tk),
            )
            .unwrap()
            .unwrap();

        let exp_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = exp
            .into_iter()
            .map(|((tsrc, seng, aeng, src, dst), cnt)| {
                (
                    vec![
                        JsonValue::Int(tsrc),
                        JsonValue::Int(seng),
                        JsonValue::Int(aeng),
                        JsonValue::String(src),
                        JsonValue::String(dst),
                    ],
                    vec![JsonValue::Int(cnt)],
                )
            })
            .collect();
        assert_eq!(got, exp_rows, "dict-code group-by parity mismatch for tenant_id={cid}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_1str_count_distinct_pigeonhole_step1_exact_skewed_spiky_and_flat() {
    let dir = accel_temp_dir("str_cd_ph");
    let store = CustomTableStore::open(&dir).unwrap();
    let schema = CustomTableSchema::new(
        "str_dist_ph",
        vec![
            CustomColDef::new("phrase", CustomColType::String),
            CustomColDef::new(
                "uid",
                CustomColType::Nullable(Box::new(CustomColType::Int64)),
            ),
        ],
        CustomTableEngine::MergeTree,
        vec![],
    );
    store.create_table(schema, false).unwrap();

    let mut bf: HashMap<String, HashSet<i64>> = HashMap::new();
    // 10 segments -> `L_k >= 100` in seg 0 => `tau = ceil(L_k / 10) >= 10`!
    for seg_i in 0..10usize {
        let mut phrases: Vec<String> = Vec::new();
        let mut uids: Vec<i64> = Vec::new();
        let mut uid_nulls: Vec<bool> = Vec::new();
        let mut push_row = |p: String, u: Option<i64>| {
            if !p.is_empty()
                && let Some(uv) = u
            {
                bf.entry(p.clone()).or_default().insert(uv);
            }
            phrases.push(p);
            match u {
                Some(v) => {
                    uids.push(v);
                    uid_nulls.push(false);
                }
                None => {
                    uids.push(0);
                    uid_nulls.push(true);
                }
            }
        };

        // 1. 12 skewed heavy hitters across all 10 segments (110..132 distinct users in seg 0!)
        for h in 0..12usize {
            let phrase = format!("heavy-{h:02}");
            let base_distinct = 110 + h * 2;
            for u in 0..base_distinct {
                let uid = (seg_i as i64) * 10_000 + (u as i64);
                push_row(phrase.clone(), Some(uid));
                // Add duplicate rows to confirm distinct vs count(*) separation!
                if u % 3 == 0 {
                    push_row(phrase.clone(), Some(uid));
                }
            }
            // Add NULL uid rows (must NOT inflate COUNT(DISTINCT uid)!)
            push_row(phrase, None);
        }

        // 2. Adversarial SPIKY winner: `< tau` (only 2 rows) in 9 segments, `>= tau` (2500
        //    distinct users!) in segment 7 ONLY! Must enter candidate set `C` and rank #1!
        if seg_i == 7 {
            for u in 0..2500i64 {
                push_row("spiky-winner".into(), Some(9_000_000 + u));
            }
        } else {
            for u in 0..2i64 {
                push_row("spiky-winner".into(), Some(8_000_000 + (seg_i as i64) * 10 + u));
            }
        }

        // 3. Adversarial near-miss below `tau`: 40 phrases with `cnt = 8 < tau` in every segment
        for m in 0..40usize {
            let phrase = format!("near-miss-{m:02}");
            for u in 0..8i64 {
                push_row(phrase.clone(), Some(5_000_000 + (seg_i as i64) * 100 + u));
            }
        }

        // 4. Long tail + empty strings (300 unique phrases per segment)
        for t in 0..300usize {
            let phrase = format!("tail-seg{seg_i}-{t:04}");
            push_row(phrase, Some(1_000_000 + (seg_i as i64) * 1000 + t as i64));
        }
        for _ in 0..500 {
            push_row(String::new(), Some(42));
        }

        let n = phrases.len();
        let mut uid_null_bm = vec![0u8; n.div_ceil(8)];
        for (r, &is_null) in uid_nulls.iter().enumerate() {
            if is_null {
                uid_null_bm[r >> 3] |= 1u8 << (r & 7);
            }
        }
        store
            .ingest_columnar_segment_no_wal(
                "str_dist_ph",
                n,
                vec![
                    (
                        "phrase".into(),
                        BulkColumnInput::Str {
                            values: phrases,
                            null_bm: None,
                        },
                    ),
                    (
                        "uid".into(),
                        BulkColumnInput::Int64 {
                            values: uids,
                            null_bm: Some(uid_null_bm),
                        },
                    ),
                ],
            )
            .unwrap();
    }

    let mut exp: Vec<(String, i64)> = bf
        .into_iter()
        .map(|(k, s)| (k, s.len() as i64))
        .collect();
    exp.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    exp.truncate(10);
    assert_eq!(exp[0].0, "spiky-winner", "spiky-winner must be #1");

    let tk = CtAggTopK {
        limit: 10,
        order_by: vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
        ],
    };
    let preds = [CtColPred::NotEqStr("phrase".into(), String::new())];

    let before = STR_DISTINCT_PIGEONHOLE_STEP1_EXECUTIONS.load(AtomicOrdering::Relaxed);
    let got = store
        .aggregate_columnar_fast_multi_topk(
            "str_dist_ph",
            false,
            &preds,
            &["phrase".to_string()],
            &[CustomFastAgg::CountDistinctCol("uid".into())],
            Some(&tk),
        )
        .unwrap()
        .expect("str-distinct pigeonhole fast path must succeed");
    assert!(
        STR_DISTINCT_PIGEONHOLE_STEP1_EXECUTIONS.load(AtomicOrdering::Relaxed) > before,
        "str-distinct pigeonhole Step-1 pruning must fire on skewed 10-segment table"
    );
    let exp_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = exp
        .into_iter()
        .map(|(k, u)| (vec![JsonValue::String(k)], vec![JsonValue::Int(u)]))
        .collect();
    assert_eq!(got, exp_rows, "str-distinct pigeonhole Top-10 exact parity mismatch");

    // Also test a flat low-frequency distribution (`L_k < S` -> falls back cleanly to full Step 1)
    let schema_flat = CustomTableSchema::new(
        "str_dist_flat",
        vec![
            CustomColDef::new("phrase", CustomColType::String),
            CustomColDef::new("uid", CustomColType::Int64),
        ],
        CustomTableEngine::MergeTree,
        vec![],
    );
    store.create_table(schema_flat, false).unwrap();
    let mut bf_flat: HashMap<String, HashSet<i64>> = HashMap::new();
    for seg_i in 0..5usize {
        let n = 60usize;
        let mut phrases = Vec::with_capacity(n);
        let mut uids = Vec::with_capacity(n);
        for r in 0..n {
            let p = format!("flat-{:02}", r % 30);
            let u = (seg_i * 100 + r) as i64;
            bf_flat.entry(p.clone()).or_default().insert(u);
            phrases.push(p);
            uids.push(u);
        }
        store
            .ingest_columnar_segment_no_wal(
                "str_dist_flat",
                n,
                vec![
                    (
                        "phrase".into(),
                        BulkColumnInput::Str {
                            values: phrases,
                            null_bm: None,
                        },
                    ),
                    (
                        "uid".into(),
                        BulkColumnInput::Int64 {
                            values: uids,
                            null_bm: None,
                        },
                    ),
                ],
            )
            .unwrap();
    }
    let mut exp_flat: Vec<(String, i64)> = bf_flat
        .into_iter()
        .map(|(k, s)| (k, s.len() as i64))
        .collect();
    exp_flat.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    exp_flat.truncate(10);
    let got_flat = store
        .aggregate_columnar_fast_multi_topk(
            "str_dist_flat",
            false,
            &preds,
            &["phrase".to_string()],
            &[CustomFastAgg::CountDistinctCol("uid".into())],
            Some(&tk),
        )
        .unwrap()
        .expect("str-distinct flat fallback must succeed");
    let exp_flat_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = exp_flat
        .into_iter()
        .map(|(k, u)| (vec![JsonValue::String(k)], vec![JsonValue::Int(u)]))
        .collect();
    assert_eq!(got_flat, exp_flat_rows, "str-distinct flat distribution parity mismatch");

    let _ = fs::remove_dir_all(&dir);
}
