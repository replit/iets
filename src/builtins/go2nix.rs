//! Opt-in adapter for go2nix's JSON resolver, supplied by the host rather
//! than a flake. Native Nix plugins cannot run inside this evaluator.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use super::Registry;
use super::paths;
use super::store_hooks::{self, Follow};
use super::text::json;
use crate::cachefs;
use crate::eval::{Error, ErrorKind, EvalResult, Evaluator, Pos, bail};
use crate::print;
use crate::runtime::{Ctx, Word};
use crate::store::hash::{HashAlgo, Hasher, base16_encode_into};
use crate::store::nar;
use crate::store::path::{StorePath, split_store_path};
use crate::store::source::{Src, SrcPath};
use crate::sys;
use crate::trace::{Digest32, sha256};
use crate::treestore;

pub fn register(r: &mut Registry) {
    r.op("resolveGoPackages", 1, resolve);
}

static MEM_CACHE: OnceLock<Mutex<HashMap<Digest32, Vec<u8>>>> = OnceLock::new();

fn mem_cache() -> &'static Mutex<HashMap<Digest32, Vec<u8>>> {
    MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_dir() -> Option<PathBuf> {
    Some(cachefs::root(None)?.join("go2nix"))
}

fn hex_key(digest: &Digest32) -> String {
    let mut s = String::with_capacity(64);
    base16_encode_into(&mut s, digest);
    s
}

fn read_disk_cache(dir: &Path, key: &str) -> Option<Vec<u8>> {
    let (f, md) = cachefs::open_entry(&dir.join(key)).file()?;
    let mut bytes = Vec::with_capacity(md.len() as usize);
    (&f).take(md.len() + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 != md.len() {
        return None;
    }
    let n = bytes.len().checked_sub(cachefs::SUM)?;
    if bytes[n..] != cachefs::checksum(key, &[&bytes[..n]]) {
        return None;
    }
    bytes.truncate(n);
    cachefs::touch_open(&f, md.modified().ok());
    Some(bytes)
}

fn write_disk_cache(dir: &Path, key: &str, payload: &[u8]) {
    let sum = cachefs::checksum(key, &[payload]);
    if cachefs::create_dir(dir).is_ok() {
        let _ = cachefs::write_atomic(dir, key, &[payload, &sum]);
    }
}

fn helper_fingerprint(helper: &Path) -> Option<Vec<u8>> {
    let md = fs::metadata(helper).ok()?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0u64, 0u32), |d| (d.as_secs(), d.subsec_nanos()));
    let mut buf = Vec::new();
    let path_bytes = sys::path_to_internal(helper);
    buf.extend_from_slice(&(path_bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(&path_bytes);
    buf.extend_from_slice(&md.len().to_le_bytes());
    buf.extend_from_slice(&mtime.0.to_le_bytes());
    buf.extend_from_slice(&mtime.1.to_le_bytes());
    if md.len() <= 64 * 1024
        && let Ok(contents) = fs::read(helper)
    {
        buf.extend_from_slice(&sha256(&contents));
    }
    Some(buf)
}

/// Content identity of `source` for cache keying. Reuses precomputed NAR hashes
/// from `ev.known` and daemon-validated immutable `/nix/store` paths in O(1)
/// without re-reading the tree; falls back to hashing the NAR for mutable local
/// directories.
fn source_identity(ev: &Evaluator, path: &[u8], source: &SrcPath) -> Result<Vec<u8>, String> {
    if let Some((base, rest)) = split_store_path(path)
        && rest.is_empty()
        && let Ok(base_str) = std::str::from_utf8(base)
        && let Ok(sp) = StorePath::from_base_name(base_str)
        && let Some(origin) = ev.known.origin(&sp)
        && let Some((nar_hash, _)) = origin.nar
    {
        let mut out = b"nar:".to_vec();
        out.extend_from_slice(nar_hash.to_sri().as_bytes());
        return Ok(out);
    }
    if let Src::Fs { accepted: None, .. } = &source.src
        && let Some(local) = source.local()
    {
        let local_bytes = sys::path_to_internal(&local);
        if ev
            .known
            .under(&local_bytes)
            .is_some_and(|(_, k)| k.origin.is_none() && k.pulled.is_none())
        {
            let mut out = b"store:".to_vec();
            out.extend_from_slice(&local_bytes);
            return Ok(out);
        }
    }
    let mut hasher = Hasher::new(HashAlgo::Sha256);
    source.nar(&mut hasher).map_err(|e| e.to_string())?;
    let mut out = b"nar:".to_vec();
    out.extend_from_slice(hasher.finish().to_sri().as_bytes());
    Ok(out)
}

fn cache_key(
    helper_fp: &[u8],
    src_id: &[u8],
    input: &serde_json::Value,
) -> Result<Digest32, String> {
    let mut canonical = input.clone();
    if let Some(obj) = canonical.as_object_mut() {
        obj.remove("src");
    }
    let json_bytes = serde_json::to_vec(&canonical).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(16 + helper_fp.len() + src_id.len() + json_bytes.len());
    buf.extend_from_slice(b"go2nix-v1\0");
    buf.extend_from_slice(&(helper_fp.len() as u64).to_le_bytes());
    buf.extend_from_slice(helper_fp);
    buf.extend_from_slice(&(src_id.len() as u64).to_le_bytes());
    buf.extend_from_slice(src_id);
    buf.extend_from_slice(&(json_bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(&json_bytes);
    Ok(sha256(&buf))
}

fn resolve(ev: &mut Evaluator, args: &[Word], pos: Pos) -> EvalResult<Word> {
    ev.trace().mark_uncacheable();
    let fail = |e| Error::boxed(ErrorKind::Eval, format!("resolveGoPackages: {e}"), pos);
    let helper = ev
        .session()
        .env
        .non_empty("IETS_GO2NIX_RESOLVER")
        .expect("registered only with a host resolver");
    let helper_path = Path::new(&helper);
    if !helper_path.is_absolute() {
        return Err(fail(
            "IETS_GO2NIX_RESOLVER must be an absolute executable path".to_string(),
        ));
    }
    ev.force_attrs(
        args[0],
        pos,
        "while evaluating the argument to builtins.resolveGoPackages",
    )?;
    let mut input = Vec::new();
    let mut context = Vec::new();
    print::print_json(ev, args[0], &mut input, &mut context, true, pos)?;
    if context
        .iter()
        .any(|c| matches!(c, Ctx::Built { .. } | Ctx::DrvDeep(_)))
    {
        bail!(
            ErrorKind::Unsupported,
            pos,
            "resolveGoPackages: derivation-backed arguments require import from derivation"
        );
    }
    let mut input: serde_json::Value =
        serde_json::from_slice(&input).map_err(|e| fail(e.to_string()))?;
    let src = input
        .get("src")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| fail("'src' must be a path or string".to_string()))?;
    let path = ev.mk_string(src.as_bytes());
    let path = paths::realise_path(ev, path, pos)?;
    store_hooks::confine(ev, &path, Follow::Full, pos)?;
    let source = store_hooks::check(ev, store_hooks::locate(ev, &path), &path, Follow::Full, pos)?;

    let key = if let Some(helper_fp) = helper_fingerprint(helper_path) {
        let src_id = source_identity(ev, &path, &source).map_err(fail)?;
        Some(cache_key(&helper_fp, &src_id, &input).map_err(fail)?)
    } else {
        None
    };

    if let Some(digest) = key
        && let Some(cached) = mem_cache().lock().unwrap().get(&digest).cloned()
    {
        let output = ev.mk_string(&cached);
        return json::from_json(ev, &[output], pos);
    }

    let disk_dir = cache_dir();
    let key_hex = key.map(|d| hex_key(&d));
    if let (Some(dir), Some(k), Some(digest)) = (&disk_dir, &key_hex, key)
        && let Some(cached) = read_disk_cache(dir, k)
    {
        mem_cache().lock().unwrap().insert(digest, cached.clone());
        let output = ev.mk_string(&cached);
        return json::from_json(ev, &[output], pos);
    }

    // Coalesce concurrent workers computing the same go2nix resolution on cold runs.
    let _fetching = key_hex
        .as_deref()
        .and_then(|k| treestore::fetch_lock(&format!("go2nix-{k}"), || {}));
    if let (Some(dir), Some(k), Some(digest)) = (&disk_dir, &key_hex, key)
        && let Some(cached) = read_disk_cache(dir, k)
    {
        mem_cache().lock().unwrap().insert(digest, cached.clone());
        let output = ev.mk_string(&cached);
        return json::from_json(ev, &[output], pos);
    }

    // Unfiltered on-disk directories (such as /nix/store paths) can be read in
    // place without round-tripping through a NAR tempfile and tempdir restore.
    let _dir: Option<tempfile::TempDir>;
    let materialized = match &source.src {
        Src::Fs { accepted: None, .. } => {
            _dir = None;
            source.local().expect("Src::Fs always has a local path")
        }
        _ => {
            let dir = tempfile::tempdir().map_err(|e| fail(e.to_string()))?;
            let mut archive = tempfile::tempfile().map_err(|e| fail(e.to_string()))?;
            source.nar(&mut archive).map_err(|e| fail(e.to_string()))?;
            archive.rewind().map_err(|e| fail(e.to_string()))?;
            let mat = dir.path().join("src");
            nar::restore_path(&mut archive, &mat).map_err(|e| fail(e.to_string()))?;
            _dir = Some(dir);
            mat
        }
    };
    input["src"] = materialized.to_string_lossy().into_owned().into();

    // A file avoids pipe backpressure if the helper writes before reading.
    let mut request = tempfile::tempfile().map_err(|e| fail(e.to_string()))?;
    serde_json::to_writer(&mut request, &input).map_err(|e| fail(e.to_string()))?;
    request.flush().map_err(|e| fail(e.to_string()))?;
    request
        .seek(SeekFrom::Start(0))
        .map_err(|e| fail(e.to_string()))?;
    let result = Command::new(helper)
        .stdin(Stdio::from(request))
        .output()
        .map_err(|e| fail(e.to_string()))?;
    if !result.status.success() {
        return Err(fail(format!(
            "resolver exited with {}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    let decoded: serde_json::Value =
        serde_json::from_slice(&result.stdout).map_err(|e| fail(e.to_string()))?;
    if !decoded.is_object() {
        return Err(fail("resolver must return a JSON object".to_string()));
    }
    if let Some(digest) = key {
        if let (Some(dir), Some(k)) = (&disk_dir, &key_hex) {
            write_disk_cache(dir, k, &result.stdout);
        }
        mem_cache()
            .lock()
            .unwrap()
            .insert(digest, result.stdout.clone());
    }
    let output = ev.mk_string(&result.stdout);
    json::from_json(ev, &[output], pos)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use crate::env::Env;
    use crate::eval::{EvalConfig, Evaluator, Pos};
    use crate::runtime::Word;
    use crate::session::Session;
    use crate::sys;

    fn evaluator(helper: Option<&Path>) -> Evaluator {
        let env = match helper {
            Some(path) => Env::isolated().with([("IETS_GO2NIX_RESOLVER", path.as_os_str())]),
            None => Env::isolated(),
        };
        EvalConfig::new()
            .session(Session::with_env(env))
            .trace(true)
            .build()
    }

    fn helper(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("resolver");
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn absent_without_host_opt_in() {
        let mut ev = evaluator(None);
        let v = ev
            .eval_string("builtins ? resolveGoPackages", b"/")
            .unwrap();
        assert_eq!(ev.force(v).unwrap(), Word::FALSE);
        assert!(ev.trace().is_cacheable());
    }

    #[test]
    fn opt_in_disables_the_tracing_cache_before_any_lookup() {
        let ev = evaluator(Some(Path::new("/unused")));
        assert!(!ev.trace().is_cacheable());
    }

    #[test]
    fn helper_must_be_an_absolute_path() {
        let mut ev = evaluator(Some(Path::new("untrusted-path-lookup")));
        let error = ev
            .eval_string("builtins.resolveGoPackages {}", b"/")
            .and_then(|v| ev.force(v))
            .unwrap_err();
        assert!(
            error.msg.contains("absolute executable path"),
            "{}",
            error.msg
        );
    }

    #[test]
    fn helper_reads_only_the_filtered_virtual_source() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("hidden"), "not in the source").unwrap();
        fs::write(
            dir.path().join("result.json"),
            r#"{"modulePath":"example.test/fixture","packages":{}}"#,
        )
        .unwrap();
        let helper = helper(
            dir.path(),
            r#"input=$(cat)
src=$(printf '%s' "$input" | sed 's/.*"src":"\([^"]*\)".*/\1/')
test ! -e "$src/hidden"
cat "$src/result.json""#,
        );
        let mut ev = evaluator(Some(&helper));
        let src = format!(
            r#"(builtins.resolveGoPackages {{
                src = builtins.path {{
                    path = {};
                    filter = p: type: type == "directory" || builtins.baseNameOf p == "result.json";
                }};
            }}).modulePath"#,
            sys::internal_string(dir.path())
        );
        let v = ev.eval_string(&src, b"/").unwrap();
        assert_eq!(
            ev.force_string_no_ctx(v, Pos::NONE, "").unwrap(),
            b"example.test/fixture"
        );
    }

    #[test]
    fn rejects_derivation_arguments_before_running_helper() {
        let dir = tempfile::tempdir().unwrap();
        let helper = helper(dir.path(), "echo should-not-run >&2; exit 3");
        let mut ev = evaluator(Some(&helper));
        let v = ev
            .eval_string(
                r#"builtins.resolveGoPackages {
                    src = derivation { name = "source"; system = "test"; builder = "/not-run"; };
                }"#,
                b"/",
            )
            .and_then(|v| ev.force(v));
        let error = v.unwrap_err();
        assert!(
            error.msg.contains("derivation-backed arguments"),
            "{}",
            error.msg
        );
    }

    #[test]
    fn helper_failures_are_evaluation_errors() {
        let dir = tempfile::tempdir().unwrap();
        let helper = helper(dir.path(), "echo resolver-failed >&2; exit 7");
        let mut ev = evaluator(Some(&helper));
        let src = format!(
            "builtins.resolveGoPackages {{ src = {}; }}",
            sys::internal_string(dir.path())
        );
        let error = ev
            .eval_string(&src, b"/")
            .and_then(|v| ev.force(v))
            .unwrap_err();
        assert!(error.msg.contains("resolver-failed"), "{}", error.msg);
        assert!(error.msg.contains('7'), "{}", error.msg);
    }

    #[test]
    fn rejects_non_object_results() {
        let dir = tempfile::tempdir().unwrap();
        let helper = helper(dir.path(), "printf '[]'");
        let mut ev = evaluator(Some(&helper));
        let src = format!(
            "builtins.resolveGoPackages {{ src = {}; }}",
            sys::internal_string(dir.path())
        );
        let error = ev
            .eval_string(&src, b"/")
            .and_then(|v| ev.force(v))
            .unwrap_err();
        assert!(error.msg.contains("JSON object"), "{}", error.msg);
    }

    #[test]
    fn preserves_pure_source_access_checks() {
        let dir = tempfile::tempdir().unwrap();
        let helper = helper(dir.path(), "echo should-not-run >&2; exit 3");
        let env = Env::isolated().with([("IETS_GO2NIX_RESOLVER", helper.as_os_str())]);
        let mut ev = EvalConfig::new()
            .session(Session::with_env(env))
            .pure(true)
            .build();
        let expr = format!(
            "builtins.resolveGoPackages {{ src = \"{}\"; }}",
            sys::internal_string(dir.path())
        );
        let error = ev
            .eval_string(&expr, b"/")
            .and_then(|v| ev.force(v))
            .unwrap_err();
        assert!(error.msg.contains("forbidden"), "{}", error.msg);
    }

    #[test]
    fn caches_valid_results_on_disk_and_invalidates_on_source_change() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        let cache = dir.path().join("cache");
        let count_file = dir.path().join("runs");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("go.mod"), "module example.test/v1\n").unwrap();
        let helper = helper(
            dir.path(),
            &format!(
                r#"printf x >> '{}'
printf '{{"modulePath":"ok"}}'"#,
                count_file.display()
            ),
        );

        let eval_once = || {
            let env = Env::isolated().with([("IETS_GO2NIX_RESOLVER", helper.as_os_str())]);
            let session = Session::with_env(env);
            let _entered = session.enter();
            session.set_cache_dir(cache.to_str().unwrap());
            let mut ev = EvalConfig::new().session(session).build();
            let expr = format!(
                "(builtins.resolveGoPackages {{ src = {}; }}).modulePath",
                sys::internal_string(&src_dir)
            );
            let v = ev.eval_string(&expr, b"/").unwrap();
            ev.force_string_no_ctx(v, Pos::NONE, "").unwrap().to_vec()
        };

        assert_eq!(eval_once(), b"ok");
        assert_eq!(fs::read(&count_file).unwrap().len(), 1);
        // Clear in-process cache to force a disk-cache hit in a second run.
        super::mem_cache().lock().unwrap().clear();
        assert_eq!(eval_once(), b"ok");
        assert_eq!(fs::read(&count_file).unwrap().len(), 1);

        // Modifying source invalidates both caches and runs the helper again.
        fs::write(src_dir.join("go.mod"), "module example.test/v2\n").unwrap();
        assert_eq!(eval_once(), b"ok");
        assert_eq!(fs::read(&count_file).unwrap().len(), 2);
    }
}
