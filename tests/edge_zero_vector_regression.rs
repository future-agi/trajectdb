//! All-zero embeddings have no direction, so they get no cosine rank.

use std::collections::BTreeMap;

use trajectdb::edge::{EdgeDistanceMetric, EdgeSearchHit, TrajectEdgeDb};

fn ids(hits: &[EdgeSearchHit]) -> Vec<&str> {
    hits.iter().map(|h| h.id.as_str()).collect()
}

#[test]
fn edge_cosine_search_skips_zero_vectors() {
    for exact in [false, true] {
        let mut db = TrajectEdgeDb::new();
        db.set_store_exact_f32(exact);
        for (id, vector) in [("zero", [0.0, 0.0, 0.0]), ("far", [-1.0, 0.2, 0.0])] {
            db.upsert_vector(id, "kb", &vector, None, BTreeMap::new()).unwrap();
        }
        let query = [1.0, 0.0, 0.0];
        assert_eq!(ids(&db.search_vectors(&query, Some("kb"), 1)), ["far"]);
        assert_eq!(ids(&db.search_vectors(&query, Some("kb"), 5)), ["far"]);
        assert!(db.search_vectors(&[0.0; 3], Some("kb"), 5).is_empty());
        assert_eq!(ids(&db.hybrid_search("", Some(&query), Some("kb"), 5)), ["far"]);
        for metric in [EdgeDistanceMetric::L2, EdgeDistanceMetric::Dot] {
            let hits = db.search_vectors_with_metric(&query, Some("kb"), 2, metric);
            assert_eq!(ids(&hits), ["zero", "far"], "{metric:?}");
        }
    }
}

#[test]
fn zero_vectors_take_no_slot_of_the_approximate_first_pass() {
    let mut db = TrajectEdgeDb::new();
    db.upsert_vector("far", "kb", &[-1.0, 0.2, 0.0], None, BTreeMap::new()).unwrap();
    // More than the first pass keeps.
    for i in 0..100 {
        db.upsert_vector(&format!("z{i:03}"), "kb", &[0.0; 3], None, BTreeMap::new()).unwrap();
    }
    assert_eq!(ids(&db.search_vectors_rabitq4(&[1.0, 0.0, 0.0], Some("kb"), 1)), ["far"]);
}

#[test]
fn edge_recall_gives_no_vector_share_to_zero_embeddings() {
    let mut db = TrajectEdgeDb::new();
    db.remember("zero", "u", "blank note", Some(vec![0.0, 0.0, 0.0]), 1, 0.5).unwrap();
    db.remember("far", "u", "other", Some(vec![-1.0, 0.2, 0.0]), 1, 0.5).unwrap();
    let recall = |text: &str, query: &[f32]| -> Vec<String> {
        db.recall_memory("u", text, Some(query), None, 5).into_iter().map(|h| h.id).collect()
    };
    assert_eq!(recall("", &[1.0, 0.0, 0.0]), ["far"]);
    assert!(recall("", &[0.0, 0.0, 0.0]).is_empty());
    // The text still finds the memory with the zero embedding.
    assert_eq!(recall("blank", &[0.0, 0.0, 0.0]), ["zero"]);
}
