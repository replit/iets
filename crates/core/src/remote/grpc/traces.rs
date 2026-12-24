//! What the configured binary caches say a resolved derivation built. The
//! farm has no call for it, so without this a floating content-addressed
//! derivation goes to a builder on each run.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::fetch::http::{Kept, Limits, Url};
use crate::remote::worker::Options;
use crate::session::Session;
use crate::store::drv::Derivation;
use crate::store::path::StorePath;
use crate::store::realisation::{cache_file, trusted_path};

pub struct Traces {
    caches: Vec<Url>,
    keys: Vec<String>,
    limits: Limits,
    session: Arc<Session>,
    idle: Mutex<Vec<Kept>>,
}

impl Traces {
    pub fn new(options: &Options) -> Traces {
        let session = Session::current();
        let caches = (options.substituters.iter())
            .filter(|url| options.substitutes && url.starts_with("http"))
            .filter_map(|url| Url::parse(url).ok())
            .collect();
        Traces {
            caches,
            keys: options.trusted_public_keys.clone(),
            limits: Limits {
                connect: Some(Duration::from_secs(5)),
                stall: Some(Duration::from_secs(30)),
                max_size: session.settings().fetch_max_size,
            },
            session,
            idle: Mutex::default(),
        }
    }

    /// The paths of all outputs of `drv`, from one cache: two builds of a
    /// derivation can differ, and their outputs must not mix.
    pub fn outputs(
        &self,
        path: &StorePath,
        drv: &Derivation,
    ) -> Option<BTreeMap<String, StorePath>> {
        let _entered = self.session.enter();
        let idle = self.idle.lock().unwrap().pop();
        let mut kept = idle.or_else(|| Kept::new().ok())?;
        let found = self.caches.iter().find_map(|cache| {
            (drv.outputs.keys())
                .map(|output| {
                    let url = cache.below(&cache_file(path, output));
                    let record = kept.get(&url, self.limits).ok()?;
                    let out = trusted_path(&record, path, output, &self.keys)?;
                    Some((output.clone(), out))
                })
                .collect()
        });
        self.idle.lock().unwrap().push(kept);
        found
    }
}
