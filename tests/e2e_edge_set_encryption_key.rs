//! Regression test: `set_encryption_key` / `set_encryption_passphrase` on a
//! plaintext persistent edge DB must atomically rewrite the `.tedge` snapshot as `TEDE`
//! and truncate `.tedge.wal` (or roll back on failure) so the DB is always reopenable
//! via standard `open_persistent_encrypted` / C-ABI APIs.
//!
//! Uses `let _ = db.set_encryption_key(k);` so this test compiles and runs against both
//! the pre-fix baseline (where `set_encryption_key` returned `()`) and the fix commit.


use std::ffi::CString;
use std::fs;
use std::os::raw::{c_char, c_void};
use std::path::PathBuf;
use std::ptr;
use trajectdb::edge::TrajectEdgeDb;
use trajectdb::edge_abi::{
    traject_edge_close, traject_edge_exec_json, traject_edge_free_str, traject_edge_is_encrypted,
    traject_edge_open_persistent, traject_edge_set_encryption_key_hex,
};

// `put_blob` returned `String` on the pre-fix baseline and `Result<String>` after.
trait WrittenBlob {
    fn written_hash(self) -> String;
}
impl WrittenBlob for String {
    fn written_hash(self) -> String {
        self
    }
}
impl<E: std::fmt::Debug> WrittenBlob for Result<String, E> {
    fn written_hash(self) -> String {
        self.expect("put_blob")
    }
}

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra43_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn native_set_encryption_key_on_plaintext_persistent_db_reopens_cleanly() {
    let dir = unique_dir("native");
    let db_path = dir.join("agent.tedge");
    let wal_path = dir.join("agent.tedge.wal");
    let key = [7u8; 32];

    let (h_a, h_b) = {
        let mut db = TrajectEdgeDb::open_persistent(&db_path).expect("open_persistent");
        let h_a = db.put_blob(b"canary-A-secret-before-key").written_hash();
        let _ = db.set_encryption_key(key);
        assert!(
            db.is_encrypted(),
            "TRA-43: expected set_encryption_key to succeed on writable persistent DB"
        );
        let h_b = db.put_blob(b"canary-B-secret-after-key").written_hash();
        // Drop WITHOUT calling checkpoint()!
        (h_a, h_b)
    };

    // Plaintext open must still fail closed (no plaintext downgrade).
    assert!(
        TrajectEdgeDb::open_persistent(&db_path).is_err(),
        "plaintext open must still fail closed on encrypted DB"
    );

    // Encrypted persistent open MUST succeed and return both canaries.
    let reopened = TrajectEdgeDb::open_persistent_encrypted(&db_path, key).expect(
        "TRA-43: open_persistent_encrypted must succeed after set_encryption_key + drop",
    );
    assert_eq!(
        reopened.get_blob(&h_a).unwrap().as_slice(),
        b"canary-A-secret-before-key"
    );
    assert_eq!(
        reopened.get_blob(&h_b).unwrap().as_slice(),
        b"canary-B-secret-after-key"
    );

    // Forensic check: zero plaintext canary bytes on disk in either file.
    let snap_bytes = fs::read(&db_path).unwrap();
    let wal_bytes = fs::read(&wal_path).unwrap();
    assert!(
        !contains_subslice(&snap_bytes, b"canary-A-secret-before-key"),
        "TRA-43: snapshot must not contain plaintext canary-A"
    );
    assert!(
        !contains_subslice(&snap_bytes, b"canary-B-secret-after-key"),
        "TRA-43: snapshot must not contain plaintext canary-B"
    );
    assert!(
        !contains_subslice(&wal_bytes, b"canary-A-secret-before-key"),
        "TRA-43: WAL must not contain plaintext canary-A"
    );
    assert!(
        !contains_subslice(&wal_bytes, b"canary-B-secret-after-key"),
        "TRA-43: WAL must not contain plaintext canary-B"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_set_encryption_passphrase_on_plaintext_persistent_db_reopens_cleanly() {
    let dir = unique_dir("passphrase");
    let db_path = dir.join("pass.tedge");
    let pass = "correct-horse-battery-staple-tra43";
    let salt = b"tra43-salt-16byt";
    let derived = trajectdb::crypto::xchacha20::derive_edge_key_from_passphrase(
        pass.as_bytes(),
        salt,
        trajectdb::crypto::xchacha20::DEFAULT_KDF_ROUNDS,
    );

    let (h_a, h_b) = {
        let mut db = TrajectEdgeDb::open_persistent(&db_path).expect("open_persistent");
        let h_a = db.put_blob(b"pass-canary-A").written_hash();
        db.set_encryption_passphrase(pass, salt)
            .expect("set_encryption_passphrase");
        assert!(db.is_encrypted());
        let h_b = db.put_blob(b"pass-canary-B").written_hash();
        (h_a, h_b)
    };

    let reopened = TrajectEdgeDb::open_persistent_encrypted(&db_path, derived)
        .expect("TRA-43: reopen with passphrase-derived key must succeed");
    assert_eq!(reopened.get_blob(&h_a).unwrap().as_slice(), b"pass-canary-A");
    assert_eq!(reopened.get_blob(&h_b).unwrap().as_slice(), b"pass-canary-B");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_abi_set_encryption_key_hex_on_plaintext_persistent_db_reopens_cleanly() {
    let dir = unique_dir("cabi");
    let db_path = dir.join("cabi.tedge");
    let path_str = db_path.to_str().unwrap();
    let key_hex = "0707070707070707070707070707070707070707070707070707070707070707";

    unsafe {
        let h = traject_edge_open_persistent(
            path_str.as_ptr() as *const c_char,
            path_str.len(),
            std::ptr::null(),
            0,
            0,
            0,
        );
        assert!(!h.is_null(), "open_persistent C-ABI");

        let put = |db, text: &str| {
            let req = format!(r#"{{"op":"put_blob","text":"{text}"}}"#);
            let ptr = traject_edge_exec_json(db, req.as_ptr() as *const c_char, req.len());
            assert!(!ptr.is_null());
            let result =
                trajectdb::codec::json::parse(std::ffi::CStr::from_ptr(ptr).to_str().unwrap())
                    .unwrap();
            traject_edge_free_str(ptr);
            result.get("hash").unwrap().as_str().unwrap().to_owned()
        };
        let hash_a = put(h, "canary-A");
        let req1 = CString::new(
            r#"{"op":"remember","id":"m1","user_id":"alice","content":"cabi-canary-A","valid_from_ms":100,"importance":0.9}"#,
        )
        .unwrap();
        let resp1 = traject_edge_exec_json(h, req1.as_ptr(), req1.as_bytes().len());
        assert!(!resp1.is_null());
        traject_edge_free_str(resp1);

        let rc = traject_edge_set_encryption_key_hex(
            h,
            key_hex.as_ptr() as *const c_char,
            key_hex.len(),
        );
        assert_eq!(rc, 0, "traject_edge_set_encryption_key_hex must return 0");
        assert_eq!(traject_edge_is_encrypted(h), 1);
        let hash_b = put(h, "canary-B");

        let req2 = CString::new(
            r#"{"op":"remember","id":"m2","user_id":"alice","content":"cabi-canary-B","valid_from_ms":200,"importance":0.9}"#,
        )
        .unwrap();
        let resp2 = traject_edge_exec_json(h, req2.as_ptr(), req2.as_bytes().len());
        assert!(!resp2.is_null());
        traject_edge_free_str(resp2);

        traject_edge_close(h);

        // Reopen without key must fail closed (NULL).
        let h_plain = traject_edge_open_persistent(
            path_str.as_ptr() as *const c_char,
            path_str.len(),
            std::ptr::null(),
            0,
            0,
            0,
        );
        assert!(
            h_plain.is_null(),
            "plaintext C-ABI reopen must fail closed after enabling encryption"
        );

        // Reopen with key_hex MUST succeed and contain both memories.
        let h_enc = traject_edge_open_persistent(
            path_str.as_ptr() as *const c_char,
            path_str.len(),
            key_hex.as_ptr() as *const c_char,
            key_hex.len(),
            0,
            0,
        );
        assert!(
            !h_enc.is_null(),
            "TRA-43: traject_edge_open_persistent(with key_hex) must succeed after set_encryption_key_hex + close"
        );

        let stats_req = CString::new(r#"{"op":"stats"}"#).unwrap();
        let stats_resp = traject_edge_exec_json(h_enc, stats_req.as_ptr(), stats_req.as_bytes().len());
        assert!(!stats_resp.is_null());
        let stats_str = std::ffi::CStr::from_ptr(stats_resp).to_str().unwrap().to_owned();
        traject_edge_free_str(stats_resp);
        assert!(
            stats_str.contains("\"memories\":2"),
            "TRA-43: expected 2 memories after encrypted C-ABI reopen, got: {stats_str}"
        );

        for (hash, text) in [(hash_a, "canary-A"), (hash_b, "canary-B")] {
            let req = format!(r#"{{"op":"get_blob","hash":"{hash}"}}"#);
            let ptr = traject_edge_exec_json(h_enc, req.as_ptr() as *const c_char, req.len());
            assert!(!ptr.is_null());
            let result =
                trajectdb::codec::json::parse(std::ffi::CStr::from_ptr(ptr).to_str().unwrap())
                    .unwrap();
            traject_edge_free_str(ptr);
            let b64 = result.get("data_b64").unwrap().as_str().unwrap();
            assert_eq!(
                trajectdb::codec::base64::base64_encode(text.as_bytes()),
                b64
            );
        }
        traject_edge_close(h_enc);
        for file in [&db_path, &dir.join("cabi.tedge.wal")] {
            let bytes = fs::read(file).unwrap();
            assert!(!bytes.is_empty());
            assert!(!contains_subslice(&bytes, b"canary-A"));
            assert!(!contains_subslice(&bytes, b"canary-B"));
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn set_encryption_key_failure_rolls_back_and_leaves_plaintext_reopenable() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_dir("rollback");
    let db_path = dir.join("rb.tedge");
    let key = [9u8; 32];

    let (h_a, h_b) = {
        let mut db = TrajectEdgeDb::open_persistent(&db_path).expect("open_persistent");
        let h_a = db.put_blob(b"rollback-canary-A").written_hash();

        // Make parent dir read-only so checkpoint snapshot rewrite fails.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let _ = db.set_encryption_key(key);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            !db.is_encrypted(),
            "TRA-43: failed set_encryption_key must roll back is_encrypted() to false"
        );
        let h_b = db.put_blob(b"rollback-canary-B").written_hash();
        (h_a, h_b)
    };

    let reopened = TrajectEdgeDb::open_persistent(&db_path)
        .expect("TRA-43: plaintext reopen must still succeed after rolled-back set_encryption_key");
    assert_eq!(
        reopened.get_blob(&h_a).unwrap().as_slice(),
        b"rollback-canary-A"
    );
    assert_eq!(
        reopened.get_blob(&h_b).unwrap().as_slice(),
        b"rollback-canary-B"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn set_encryption_key_failure_on_empty_wal_rolls_back_key() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_dir("rollback_empty");
    let db_path = dir.join("rbe.tedge");
    let wal_path = dir.join("rbe.tedge.wal");

    let h = {
        let mut db = TrajectEdgeDb::open_persistent(&db_path).expect("open_persistent");
        // Nothing written: the pre-rotation drain is skipped, so the failure lands after the
        // key is set and must take the post-key rollback path.
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let _ = db.set_encryption_key([11u8; 32]);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            !db.is_encrypted(),
            "TRA-43: pre-rename failure with an empty WAL must roll back the key"
        );
        db.put_blob(b"rollback-empty-canary").written_hash()
    };

    let reopened = TrajectEdgeDb::open_persistent(&db_path)
        .expect("plaintext reopen must succeed after a rolled-back key on an empty WAL");
    assert_eq!(
        reopened.get_blob(&h).unwrap().as_slice(),
        b"rollback-empty-canary"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn jni_set_encryption_key_on_plaintext_persistent_db_reopens_cleanly() {
    use trajectdb::edge_abi::jni::{
        JArray, JBoolean, JByte, JByteArray, JChar, JClass, JInt, JNIEnv, JSize, JString,
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose,
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson,
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeIsEncrypted,
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpenPersistent,
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeSetEncryptionKey, JniNativeInterface,
    };

    struct MockJString {
        units: Vec<u16>,
    }
    struct MockJByteArray {
        bytes: Vec<u8>,
    }

    unsafe extern "system" fn mock_new_string(
        _env: JNIEnv,
        chars: *const JChar,
        len: JSize,
    ) -> JString {
        let slice = if chars.is_null() || len <= 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(chars, len as usize) }
        };
        Box::into_raw(Box::new(MockJString {
            units: slice.to_vec(),
        })) as JString
    }
    unsafe extern "system" fn mock_get_string_length(_env: JNIEnv, jstr: JString) -> JSize {
        if jstr.is_null() {
            return 0;
        }
        unsafe { (&*(jstr as *const MockJString)).units.len() as JSize }
    }
    unsafe extern "system" fn mock_get_string_chars(
        _env: JNIEnv,
        jstr: JString,
        is_copy: *mut JBoolean,
    ) -> *const JChar {
        if jstr.is_null() {
            return ptr::null();
        }
        if !is_copy.is_null() {
            unsafe { *is_copy = 0 };
        }
        unsafe { (&*(jstr as *const MockJString)).units.as_ptr() }
    }
    unsafe extern "system" fn mock_release_string_chars(
        _env: JNIEnv,
        _jstr: JString,
        _chars: *const JChar,
    ) {
    }
    unsafe extern "system" fn mock_get_array_length(_env: JNIEnv, arr: JArray) -> JSize {
        if arr.is_null() {
            return 0;
        }
        unsafe { (&*(arr as *const MockJByteArray)).bytes.len() as JSize }
    }
    unsafe extern "system" fn mock_get_byte_array_elements(
        _env: JNIEnv,
        arr: JByteArray,
        is_copy: *mut JBoolean,
    ) -> *mut JByte {
        if arr.is_null() {
            return ptr::null_mut();
        }
        if !is_copy.is_null() {
            unsafe { *is_copy = 0 };
        }
        unsafe { (&mut *(arr as *mut MockJByteArray)).bytes.as_mut_ptr() as *mut JByte }
    }
    unsafe extern "system" fn mock_release_byte_array_elements(
        _env: JNIEnv,
        _arr: JByteArray,
        _elems: *mut JByte,
        _mode: JInt,
    ) {
    }

    let make_str = |s: &str| -> JString {
        Box::into_raw(Box::new(MockJString {
            units: s.encode_utf16().collect(),
        })) as JString
    };
    let take_str = |js: JString| -> String {
        assert!(!js.is_null(), "expected non-null JString");
        let boxed = unsafe { Box::from_raw(js as *mut MockJString) };
        String::from_utf16(&boxed.units).unwrap()
    };
    let drop_str = |js: JString| {
        if !js.is_null() {
            let _ = unsafe { Box::from_raw(js as *mut MockJString) };
        }
    };
    let make_bytes = |b: &[u8]| -> JByteArray {
        Box::into_raw(Box::new(MockJByteArray { bytes: b.to_vec() })) as JByteArray
    };
    let drop_bytes = |ja: JByteArray| {
        if !ja.is_null() {
            let _ = unsafe { Box::from_raw(ja as *mut MockJByteArray) };
        }
    };

    let mut vt = JniNativeInterface::zeroed();
    vt.new_string = Some(mock_new_string);
    vt.get_string_length = Some(mock_get_string_length);
    vt.get_string_chars = Some(mock_get_string_chars);
    vt.release_string_chars = Some(mock_release_string_chars);
    vt.get_array_length = Some(mock_get_array_length);
    vt.get_byte_array_elements = Some(mock_get_byte_array_elements);
    vt.release_byte_array_elements = Some(mock_release_byte_array_elements);

    let mut env_ptr: *const JniNativeInterface = &vt;
    let env: JNIEnv = &mut env_ptr;
    let cls: JClass = ptr::null_mut::<c_void>();

    let dir = unique_dir("jni");
    let db_path = dir.join("jni.tedge");
    let wal_path = dir.join("jni.tedge.wal");
    let path_js = make_str(db_path.to_str().unwrap());
    let key = [0x07u8; 32];
    let key_arr = make_bytes(&key);
    let key_hex_js = make_str(&"07".repeat(32));

    let h = unsafe {
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpenPersistent(
            env,
            cls,
            path_js,
            ptr::null_mut(),
            0,
            0,
        )
    };
    assert!(h > 0, "JNI nativeOpenPersistent plaintext failed");
    assert_eq!(
        unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeIsEncrypted(env, cls, h) },
        0
    );

    let req1 = make_str(
        r#"{"op":"remember","id":"jm1","user_id":"alice","content":"jni-canary-before-key","valid_from_ms":100,"importance":0.9}"#,
    );
    let r1 = take_str(unsafe {
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, cls, h, req1)
    });
    drop_str(req1);
    assert!(r1.contains("\"ok\":true"), "unexpected r1: {r1}");

    let rc = unsafe {
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeSetEncryptionKey(env, cls, h, key_arr)
    };
    assert_eq!(rc, 0, "JNI nativeSetEncryptionKey must succeed");
    assert_eq!(
        unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeIsEncrypted(env, cls, h) },
        1
    );

    let req2 = make_str(
        r#"{"op":"remember","id":"jm2","user_id":"alice","content":"jni-canary-after-key","valid_from_ms":200,"importance":0.9}"#,
    );
    let r2 = take_str(unsafe {
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, cls, h, req2)
    });
    drop_str(req2);
    assert!(r2.contains("\"ok\":true"), "unexpected r2: {r2}");

    unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose(env, cls, h) };

    // Plaintext reopen must fail closed.
    let h_plain = unsafe {
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpenPersistent(
            env,
            cls,
            path_js,
            ptr::null_mut(),
            0,
            0,
        )
    };
    assert_eq!(h_plain, 0, "JNI plaintext reopen must fail closed");

    // Encrypted reopen must succeed and preserve both memories.
    let h_enc = unsafe {
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpenPersistent(
            env,
            cls,
            path_js,
            key_hex_js,
            0,
            0,
        )
    };
    assert!(h_enc > 0, "JNI encrypted reopen must succeed");
    let stats_req = make_str(r#"{"op":"stats"}"#);
    let stats = take_str(unsafe {
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, cls, h_enc, stats_req)
    });
    drop_str(stats_req);
    assert!(
        stats.contains("\"memories\":2"),
        "expected 2 memories after JNI encrypted reopen, got: {stats}"
    );
    unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose(env, cls, h_enc) };

    // On-disk snapshot and WAL must not contain plaintext canaries.
    for file in [&db_path, &wal_path] {
        let bytes = fs::read(file).unwrap();
        assert!(!bytes.is_empty());
        assert!(!contains_subslice(&bytes, b"jni-canary-before-key"));
        assert!(!contains_subslice(&bytes, b"jni-canary-after-key"));
    }

    drop_str(path_js);
    drop_str(key_hex_js);
    drop_bytes(key_arr);
    let _ = fs::remove_dir_all(&dir);
}
