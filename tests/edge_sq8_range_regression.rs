//! Vectors whose values span more than the f32 range.

use std::collections::BTreeMap;

use trajectdb::edge::{EdgeDistanceMetric, EdgeSearchHit, TrajectEdgeDb};

fn upsert(db: &mut TrajectEdgeDb, id: &str, vector: [f32; 2]) {
    db.upsert_vector(id, "", &vector, None, BTreeMap::new()).unwrap();
}

fn assert_hits(hits: &[EdgeSearchHit], want: [(&str, f64); 2]) {
    assert_eq!(hits.len(), 2);
    for (hit, (id, score)) in hits.iter().zip(want) {
        assert_eq!(hit.id, id, "{hits:?}");
        let tolerance = score.abs().max(0.01) * 1e-3;
        assert!((hit.score - score).abs() <= tolerance, "{id}: {} != {score}", hit.score);
    }
}

fn check(db: &TrajectEdgeDb) {
    let search = |q: [f32; 2], metric| db.search_vectors_with_metric(&q, None, 2, metric);
    let cosine = search([1.0, -1.0], EdgeDistanceMetric::Cosine);
    assert_hits(&cosine, [("a", 1.0), ("b", std::f64::consts::FRAC_1_SQRT_2)]);
    assert!(cosine[0].score > 0.99999);
    assert_hits(&search([1.0, -1.0], EdgeDistanceMetric::Dot), [("a", 4e38), ("b", 1.0)]);
    assert_hits(&search([1.0, -1.0], EdgeDistanceMetric::L2), [("b", -1.0), ("a", -2.8284e38)]);
    for (got, want) in db.get_vector("a").unwrap().into_iter().zip([2e38f32, -2e38]) {
        assert!((got / want - 1.0).abs() < 1e-3, "{got} != {want}");
    }
    // The norm of this query is above the f32 maximum.
    let far = search([3e38, 3e38], EdgeDistanceMetric::Cosine);
    assert_hits(&far, [("b", std::f64::consts::FRAC_1_SQRT_2), ("a", 0.0)]);
}

#[test]
fn edge_sq8_handles_vectors_wider_than_f32_range() {
    for exact in [false, true] {
        let mut db = TrajectEdgeDb::new();
        db.set_store_exact_f32(exact);
        upsert(&mut db, "a", [2e38, -2e38]);
        upsert(&mut db, "b", [1.0, 0.0]);
        check(&db);
        let mut db = TrajectEdgeDb::from_bytes(&db.to_bytes().unwrap()).unwrap();
        check(&db);

        // More documents than the approximate first pass keeps.
        for i in 0..100 {
            upsert(&mut db, &format!("b{i:03}"), [1.0, 0.0]);
        }
        let hits = db.search_vectors_rabitq4(&[1.0, -1.0], None, 1);
        assert_eq!(hits[0].id, "a");

        // A stored vector whose norm is above the f32 maximum.
        upsert(&mut db, "big", [3e38, 3e38]);
        let hits = db.search_vectors_rabitq4(&[1.0, 1.0], None, 1);
        assert_eq!(hits[0].id, "big");
        assert!(hits[0].score > 0.99999, "{}", hits[0].score);
    }
}

#[test]
fn a_query_too_large_to_rotate_is_ranked_exactly() {
    let mut db = TrajectEdgeDb::new();
    // 200 directions, from [1, 0] towards [0, 1]. The best match for [1, 1] is in the middle.
    for i in 0..200u16 {
        let angle = f32::from(i) / 199.0 * std::f32::consts::FRAC_PI_2;
        upsert(&mut db, &format!("v{i:03}"), [angle.cos(), angle.sin()]);
    }
    let query = [3e38, 3e38];
    let exact = db.search_vectors(&query, None, 5);
    let fast = db.search_vectors_rabitq4(&query, None, 5);
    let ids = |hits: &[EdgeSearchHit]| hits.iter().map(|h| h.id.clone()).collect::<Vec<_>>();
    assert!(exact[0].score > 0.9999, "{}", exact[0].score);
    assert_eq!(ids(&fast), ids(&exact));
}
