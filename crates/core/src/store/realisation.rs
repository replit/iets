//! A binary cache's record of what a derivation built
//! (realisation.cc, served as `build-trace-v2/<drv>/<output>.doi`).

use serde_json::{Value, json};

use super::narinfo::verify;
use super::path::StorePath;

/// realisation.cc:UnkeyedRealisation::fingerprint, what a signature covers.
fn fingerprint(drv: &StorePath, output: &str, out: &StorePath) -> String {
    json!({
        "key": { "drvPath": drv.base_name(), "outputName": output },
        "value": { "outPath": out.base_name() },
    })
    .to_string()
}

/// Where the cache holds the record of `drv!output`.
pub fn cache_file(drv: &StorePath, output: &str) -> String {
    format!("build-trace-v2/{}/{output}.doi", drv.base_name())
}

/// The path that `record` gives `drv!output`, when one of `keys` signed it.
pub fn trusted_path(
    record: &[u8],
    drv: &StorePath,
    output: &str,
    keys: &[String],
) -> Option<StorePath> {
    let record: Value = serde_json::from_slice(record).ok()?;
    let out = record.get("outPath")?.as_str()?;
    let out = StorePath::from_base_name(out)
        .or_else(|_| StorePath::parse(out))
        .ok()?;
    let fp = fingerprint(drv, output, &out);
    let signed = record.get("signatures")?.as_array()?.iter().any(|sig| {
        let sig = match sig {
            Value::String(sig) => Some(sig.clone()),
            sig => sig["keyName"]
                .as_str()
                .zip(sig["sig"].as_str())
                .map(|(name, sig)| format!("{name}:{sig}")),
        };
        sig.is_some_and(|sig| verify(fp.as_bytes(), &sig, keys))
    });
    signed.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &str =
        r#"{"outPath":"xdghaw4bw6gxnwvicsmbfik998p6hk7h-iface","signatures":[SIG]}"#;

    #[test]
    fn a_record_needs_a_trusted_signature() {
        let drv = StorePath::from_base_name("zkrvjny00ncahx0v7yi6zdlmmghzlaxx-iface.drv").unwrap();
        for sig in ["", r#""k:AAAA""#, r#"{"keyName":"k","sig":"AAAA"}"#] {
            let record = RECORD.replace("SIG", sig);
            assert_eq!(
                trusted_path(record.as_bytes(), &drv, "out", &["k:AAAA".to_owned()]),
                None
            );
        }
    }
}
