#![allow(clippy::question_mark)]

use crate::{Krate, Krates, Path, PathBuf, advisories::model};
use anyhow::Context as _;
use log::{debug, info};
use rayon::{iter::ParallelIterator, prelude::IntoParallelRefIterator};
use std::fmt;
use url::Url;

/// The default, official, rustsec advisory database
pub const DEFAULT_URL: &str = "https://github.com/RustSec/advisory-db";

/// Whether the database will be fetched or not
#[derive(Copy, Clone)]
pub enum Fetch {
    Allow,
    Disallow(std::time::Duration),
}

pub struct AdvisoryDb {
    /// Remote url of the database
    pub url: Url,
    /// The deserialized collection of advisories
    pub db: Database,
    /// The path to the backing repository
    pub path: PathBuf,
    /// The time of the last fetch of the db
    pub fetch_time: jiff::Timestamp,
}

impl AdvisoryDb {
    pub fn load(url: Url, root_db_path: PathBuf, fetch: Fetch) -> anyhow::Result<Self> {
        let db_url = &url;
        let db_path = url_to_db_path(root_db_path, db_url)?;

        let fetch_start = std::time::Instant::now();
        match fetch {
            Fetch::Allow => {
                debug!("Fetching advisory database with git cli from '{db_url}'");

                let res = crate::git::fetch_repo(db_url.as_str(), &db_path, "main").with_context(
                    || format!("failed to fetch advisory database {db_url} with cli"),
                )?;

                log::debug!("{res} {db_url}");
            }
            Fetch::Disallow(_) => {
                debug!("Opening advisory database at '{db_path}'");
            }
        }

        // Verify that the repository is actually valid and that it is fresh
        let fetch_time = crate::git::get_fetch_time(&db_path)?;

        // Ensure that the upstream repository hasn't gone stale, ie, they've
        // configured cargo-deny to not fetch the remote database(s), but they've
        // failed to update the database manually
        if let Fetch::Disallow(max_staleness) = fetch {
            anyhow::ensure!(
                fetch_time
                    > jiff::Timestamp::now()
                        .checked_sub(max_staleness)
                        .context("unable to compute oldest allowable update timestamp")?,
                "repository is stale (last update: {fetch_time})"
            );
        } else {
            info!(
                "advisory database {db_url} fetched in {:?}",
                fetch_start.elapsed()
            );
        }

        debug!("loading advisory database from {db_path}");

        let res = Database::open(&db_path).context("failed to load advisory database");

        debug!("finished loading advisory database from {db_path}");

        res.map(|db| Self {
            url,
            db,
            path: db_path,
            fetch_time,
        })
    }
}

impl fmt::Debug for AdvisoryDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdvisoryDb")
            .field("url", &self.url)
            .field("path", &self.path)
            .finish()
    }
}

/// A collection of [`Database`]s that is used to query advisories
/// in many different databases.
///
/// [`Database`]: https://docs.rs/rustsec/latest/rustsec/database/struct.Database.html
pub struct DbSet {
    pub dbs: Vec<AdvisoryDb>,
    pub lock: Option<tame_index::flock::FileLock>,
}

impl DbSet {
    pub fn load(root: PathBuf, mut urls: Vec<Url>, fetch: Fetch) -> anyhow::Result<Self> {
        if urls.is_empty() {
            info!("No advisory database configured, falling back to default '{DEFAULT_URL}'");
            urls.push(Url::parse(DEFAULT_URL).unwrap());
        }

        // Acquire an exclusive lock, even if we aren't fetching, to prevent
        // other cargo-deny processes from performing mutations
        let lock_path = root.join("db.lock");
        let lock = tame_index::flock::LockOptions::new(&lock_path)
            .exclusive(false)
            .lock(|path| {
                log::info!("waiting on advisory db lock '{path}'");
                Some(std::time::Duration::from_secs(60))
            })
            .context("failed to acquire advisory database lock")?;

        use rayon::prelude::*;
        let mut dbs = Vec::with_capacity(urls.len());
        urls.into_par_iter()
            .map(|url| AdvisoryDb::load(url, root.clone(), fetch))
            .collect_into_vec(&mut dbs);

        Ok(Self {
            dbs: dbs.into_iter().collect::<Result<Vec<_>, _>>()?,
            lock: Some(lock),
        })
    }

    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &AdvisoryDb> {
        self.dbs.iter()
    }

    #[inline]
    pub fn has_advisory(&self, id: &str) -> bool {
        self.dbs
            .iter()
            .any(|adb| adb.db.advisories.contains_key(id))
    }
}

impl fmt::Debug for DbSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbSet").field("dbs", &self.dbs).finish()
    }
}

/// Convert an advisory url to a directory underneath a specified root
///
/// This uses a similar, but different, scheme to how cargo names eg. index
/// directories, we take the path portion of the url and use that as a friendly
/// identifier, but then hash the url as the user provides it to ensure the
/// directory name is unique
fn url_to_db_path(mut db_path: PathBuf, url: &Url) -> anyhow::Result<PathBuf> {
    let url = Url::parse(&url.as_str().to_lowercase())?;
    let name = url
        .path_segments()
        .and_then(|mut ps| ps.next_back())
        .unwrap_or("empty_");

    let hash = twox_hash::XxHash64::oneshot(0xca80de71, url.as_str().as_bytes());
    db_path.push(format!("{name}-{hash:016x}"));

    Ok(db_path)
}

pub struct Report<'db, 'k> {
    pub advisories: Vec<(&'db model::Advisory<'static>, Vec<&'k Krate>)>,
    /// For backwards compatibility with cargo-audit, we optionally serialize the
    /// reports to JSON and output them in addition to the normal cargo-deny
    /// diagnostics
    pub serialized_reports: Vec<serde_json::Value>,
}

impl<'db, 'k> Report<'db, 'k> {
    pub fn generate(
        cfg: &crate::advisories::cfg::ValidConfig,
        advisory_dbs: &'db DbSet,
        krates: &'k Krates,
        serialize_reports: bool,
    ) -> Self {
        let mut serialized_reports = Vec::with_capacity(if serialize_reports {
            advisory_dbs.dbs.len()
        } else {
            0
        });

        let mut advisories = Vec::new();

        for advisory_db in advisory_dbs.iter() {
            let mut db_advisories: Vec<_> = advisory_db
                .db
                .advisories
                .par_iter()
                .filter_map(|(_id, entry)| {
                    let mut matched: Vec<_> = krates
                        .krates_by_name(entry.advisory.advisory.krate)
                        .filter_map(move |km| {
                            let ksrc = km.krate.source.as_ref()?;

                            // Validate the crate's source is the same as the advisory
                            if !ksrc.matches_rustsec(entry.advisory.advisory.source.as_ref()) {
                                return None;
                            }

                            // Ensure the crate's version is actually affected
                            if !is_affected(&entry.advisory.versions, &km.krate.version) {
                                return None;
                            }

                            Some(km.krate)
                        })
                        .collect();

                    matched.sort();
                    (!matched.is_empty()).then_some((&entry.advisory, matched))
                })
                .collect();

            if serialize_reports {
                let mut warnings =
                    std::collections::BTreeMap::<&'static str, Vec<serde_json::Value>>::new();
                let mut vulns = Vec::new();

                for (adv, k) in &db_advisories {
                    // Don't serialize withdrawn advisories to match the previous behavior if completely ignoring
                    // them, but if this gets removed for whatever reason, add metadata to the serialized report to
                    // indicate it's been withdrawn
                    if adv.advisory.withdrawn.is_some() {
                        continue;
                    }

                    for krate in k {
                        let package = serde_json::json!({
                            "name": krate.name,
                            "version": krate.version,
                            "source": krate.source.as_ref().map(|s| s.to_string()),
                            // TODO: Get this info from the lockfile
                            "checksum": serde_json::Value::Null,
                            "dependencies": [],
                            "replace": serde_json::Value::Null,
                        });

                        if let Some(informational) = &adv.advisory.informational {
                            let kind = match informational {
                                model::Informational::Unmaintained => "unmaintained",
                                model::Informational::Unsound => "unsound",
                                model::Informational::Notice => "notice",
                                model::Informational::Other(o) => o,
                            };

                            warnings.entry(kind).or_default().push(serde_json::json!({
                                "kind": kind,
                                "package": package,
                                "advisory": adv.advisory.to_json(),
                                "affected": adv.affected.as_ref().map(|aff| aff.to_json()),
                                "versions": adv.versions.to_json(),
                            }));
                        } else {
                            vulns.push(serde_json::json!({
                                "advisory": adv.advisory.to_json(),
                                "versions": adv.versions.to_json(),
                                "affected": adv.affected.as_ref().map(|aff| aff.to_json()),
                                "package": package,
                            }));
                        }
                    }
                }

                serialized_reports.push(serde_json::json!({
                    // This is extremely cargo-audit specific, we fill it out a bit lazily
                    "settings": serde_json::json!({
                        "target_arch": [],
                        "target_os": [],
                        "severity": serde_json::Value::Null,
                        "ignore": serde_json::Value::Array(cfg.ignore.iter().map(|i| serde_json::Value::String(i.id.value.clone())).collect()),
                        "informational_warnings": [
                            "notice",
                            "unmaintained",
                            "unsound",
                        ],
                    }),
                    "lockfile": {
                        "dependency-count": krates.len(),
                    },
                    "vulnerabilities": vulns,
                    "warnings": warnings,
                }));
            }

            advisories.append(&mut db_advisories);
        }

        advisories.sort_by_key(|(a, _)| a.advisory.id);

        Self {
            advisories,
            serialized_reports,
        }
    }
}

#[allow(dead_code)]
pub struct DbEntry {
    mmap: memmap2::Mmap,
    path: crate::PathBuf,
    pub advisory: model::Advisory<'static>,
}

impl DbEntry {
    #[inline]
    fn load(path: crate::PathBuf) -> anyhow::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(false)
            .create(false)
            .open(&path)
            .with_context(|| format!("failed to open {path}"))?;

        #[allow(unsafe_code)]
        // SAFETY: we lock to at least prevent other cargo-deny processes from
        // mutating the files on disk, though of course other processes could,
        // though the checkout directory is specific enough that this _shouldn't_
        // be an issue in normal cases
        let (mmap, advisory) = unsafe {
            let mmap =
                memmap2::Mmap::map(&file).with_context(|| format!("failed to map {path}"))?;

            let advisory =
                super::parse::parse(std::slice::from_raw_parts(mmap.as_ptr(), mmap.len()))
                    .with_context(|| format!("failed to parse advisory from '{path}'"))?;

            (mmap, advisory)
        };

        Ok(Self {
            mmap,
            path,
            advisory,
        })
    }
}

pub struct Database {
    pub advisories: std::collections::BTreeMap<String, DbEntry>,
}

impl Database {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let root = path.join("crates");

        anyhow::ensure!(root.exists(), "failed to find expected `crates` directory");

        let mut advisories = std::collections::BTreeMap::<String, DbEntry>::new();

        for entry in walkdir::WalkDir::new(&root) {
            match entry {
                Ok(entry) => {
                    if !entry.file_type().is_file() {
                        continue;
                    }

                    let Ok(path) = crate::PathBuf::from_path_buf(entry.into_path()) else {
                        // It's incredibly unlikely that a database would have non-utf8 paths
                        log::debug!("skipping non-utf8 path");
                        continue;
                    };

                    if path.extension() != Some("md") {
                        continue;
                    }

                    let entry = DbEntry::load(path)?;
                    // Ignore advisories with the placeholder identifier, just as rustsec does
                    // TODO: would need to be updated if other databases used their own placeholder
                    if entry.advisory.advisory.id == "RUSTSEC-0000-0000" {
                        log::debug!("ignoring advisory with placeholder id '{}'", entry.path);
                        continue;
                    }

                    if let Some(existing) = advisories.get(entry.advisory.advisory.id) {
                        log::warn!(
                            "ignoring advisory from '{}' with id '{}', an advisory with that id was already loaded from '{}'",
                            entry.path,
                            entry.advisory.advisory.id,
                            existing.path
                        );
                    } else {
                        assert!(
                            advisories
                                .insert(entry.advisory.advisory.id.to_owned(), entry)
                                .is_none(),
                            "we just inserted over an existing entry even though we just checked for it"
                        );
                    }
                }
                Err(error) => {
                    log::warn!("failed to read directory entry: {error}");
                }
            }
        }

        anyhow::ensure!(
            !advisories.is_empty(),
            "failed to load any advisories in the database"
        );

        Ok(Self { advisories })
    }

    #[inline]
    pub fn get(&self, id: &str) -> Option<&model::Advisory<'static>> {
        self.advisories.get(id).map(|adv| &adv.advisory)
    }
}

/// A much simpler version of the [`Versions::is_vulnerable`](https://github.com/rustsec/rustsec/blob/cf93efe036c112c5b2737857b991d12c15f43951/rustsec/src/advisory/versions.rs#L22)
/// method
///
/// Rustsec does a bunch of error checking, whereas we assume that an advisory can't enter the database if it has malformed
/// (ie overlapping) version ranges, though this may need to change if someone uses cargo-deny for a non-rustsec db that
/// they introduce bad advisories into. It also essentially does a negation to conform with <https://github.com/google/osv.dev>
/// which is not interesting for this crate
#[inline]
pub fn is_affected(versions: &model::Versions, version: &semver::Version) -> bool {
    find_unaffected_req(versions, version).is_none()
}

pub fn find_unaffected_req<'v>(
    versions: &'v model::Versions,
    version: &semver::Version,
) -> Option<&'v semver::VersionReq> {
    if versions.patched.is_empty() && versions.unaffected.is_empty() {
        return None;
    }

    fn check<'v>(
        reqs: &'v [semver::VersionReq],
        vers: &semver::Version,
    ) -> Option<&'v semver::VersionReq> {
        // We can't just blindly use semver's requirement checking here due to https://github.com/dtolnay/semver/issues/172
        if vers.pre.is_empty() {
            return reqs.iter().find(|req| req.matches(vers));
        }

        use std::cmp::Ordering as Or;

        fn cmp_pre(comp: &semver::Comparator, vers: &semver::Version) -> Or {
            match (comp.pre.is_empty(), vers.pre.is_empty()) {
                (true, true) => Or::Equal,
                (false, true) => Or::Greater,
                (true, false) => Or::Less,
                _ => {
                    // preleases are trash, but, at least currently, all of the vulnerabilities have versions that follow
                    // the basic <some alphabetic id><some integer> though several don't follow the spec and don't separate
                    // the components with a '.', so we can't rely on that for splitting.
                    let vs = vers.pre.as_str();
                    let cs = comp.pre.as_str();
                    if let Some((vi, ci)) = vs
                        .find(|c: char| c.is_ascii_digit())
                        .zip(cs.find(|c: char| c.is_ascii_digit()))
                        && vi == ci
                        && vs[..vi] == cs[..ci]
                    {
                        let vn = vs[vi..].chars().fold(0u32, |acc, c| {
                            if c.is_ascii_digit() {
                                acc * 10 + c as u32 - '0' as u32
                            } else {
                                acc
                            }
                        });

                        let cn = cs[ci..].chars().fold(0u32, |acc, c| {
                            if c.is_ascii_digit() {
                                acc * 10 + c as u32 - '0' as u32
                            } else {
                                acc
                            }
                        });

                        vn.cmp(&cn)
                    } else {
                        vs.cmp(cs)
                    }
                }
            }
        }

        reqs.iter().find(|req| {
            // rustsec only allows up to 2 comparators https://github.com/rustsec/rustsec/blob/cf93efe036c112c5b2737857b991d12c15f43951/rustsec/src/osv/unaffected_range.rs#L116-L121
            fn cmp(comp: &semver::Comparator, vers: &semver::Version) -> bool {
                use semver::Op;

                let exact = || {
                    comp.major == vers.major
                        && comp.minor.is_none_or(|m| m == vers.minor)
                        && comp.patch.is_none_or(|p| p == vers.patch)
                        && comp.pre.as_str() == vers.pre.as_str()
                };

                let greater = || match vers.major.cmp(&comp.major) {
                    Or::Equal => {
                        let Some(minor) = comp.minor else {
                            return false;
                        };

                        match vers.minor.cmp(&minor) {
                            Or::Equal => {
                                let Some(patch) = comp.patch else {
                                    return vers.patch > 0 || cmp_pre(comp, vers) == Or::Greater;
                                };

                                vers.patch > patch
                                    || cmp_pre(comp, vers) == Or::Greater && vers.patch >= patch
                            }
                            Or::Greater => true,
                            Or::Less => false,
                        }
                    }
                    Or::Greater => true,
                    Or::Less => false,
                };

                let lesser = || match vers.major.cmp(&comp.major) {
                    Or::Equal => {
                        let Some(minor) = comp.minor else {
                            return false;
                        };

                        match vers.minor.cmp(&minor) {
                            Or::Equal => {
                                let Some(patch) = comp.patch else {
                                    return cmp_pre(comp, vers) == Or::Less;
                                };

                                vers.patch < patch
                                    || cmp_pre(comp, vers) == Or::Less && vers.patch <= patch
                            }
                            Or::Greater => false,
                            Or::Less => true,
                        }
                    }
                    Or::Greater => false,
                    Or::Less => true,
                };

                match comp.op {
                    Op::Greater => greater(),
                    Op::GreaterEq => greater() || exact(),
                    Op::Less => lesser(),
                    Op::LessEq => lesser() || exact(),
                    Op::Exact => exact(),
                    Op::Caret => {
                        if comp.major != vers.major {
                            return false;
                        }

                        let Some(minor) = comp.minor else {
                            return true;
                        };

                        let Some(patch) = comp.patch else {
                            if comp.major > 0 {
                                return vers.minor >= minor;
                            } else {
                                return vers.minor == minor;
                            }
                        };

                        if comp.major > 0 {
                            if vers.minor != minor {
                                return vers.minor > minor;
                            } else if vers.patch != patch {
                                return vers.patch > patch;
                            }
                        } else if minor > 0 {
                            if vers.minor != minor {
                                return false;
                            } else if vers.patch != patch {
                                return vers.patch > patch;
                            }
                        } else if vers.minor != minor || vers.patch != patch {
                            return false;
                        }

                        cmp_pre(comp, vers) != Or::Less
                    }
                    Op::Tilde => {
                        if comp.major != vers.major {
                            return false;
                        }

                        if let Some(minor) = comp.minor
                            && minor != vers.minor
                        {
                            return false;
                        }

                        if let Some(patch) = comp.patch
                            && patch != vers.patch
                        {
                            return patch < vers.patch;
                        }

                        cmp_pre(comp, vers) != Or::Less
                    }
                    _ => unreachable!("fucking non-exhaustive"),
                }
            }

            req.comparators.iter().all(|comp| cmp(comp, vers))
        })
    }

    check(&versions.patched, version).or_else(|| check(&versions.unaffected, version))
}

#[cfg(test)]
mod test {
    macro_rules! vr {
        ($vs:expr) => {
            $vs.iter().map(|s| s.parse().unwrap()).collect()
        };
    }

    macro_rules! v {
        ($vs:expr) => {
            $vs.iter().map(|s| s.parse::<semver::Version>().unwrap())
        };

        (s $vs:literal) => {
            $vs.parse().unwrap()
        };
    }

    /// Rustsec considers a prepatch of a version that introduces a vulnerability to not contain that vulnerability
    #[test]
    fn matches_rustsec() {
        // RUSTSEC-2023-0074 - zerocopy
        let vs = super::model::Versions {
            patched: vr!([
                ">= 0.2.9, < 0.3.0",
                ">= 0.3.2, < 0.4.0",
                ">= 0.4.1, < 0.5.0",
                ">= 0.5.2, < 0.6.0",
                ">= 0.6.6, < 0.7.0",
                ">= 0.7.31"
            ]),
            unaffected: vr!(["< 0.2.2"]),
        };

        assert!(super::is_affected(&vs, &v!(s "0.6.3-alpha")));

        for version in v!([
            "0.7.0-alpha",
            "0.7.0-alpha.1",
            "0.7.0-alpha.2",
            "0.7.0-alpha.3",
            "0.7.0-alpha.4",
            "0.7.0-alpha.5"
        ]) {
            assert!(!super::is_affected(&vs, &version));
        }

        // trust-dns-server - RUSTSEC-2023-0041
        let vs = super::model::Versions {
            patched: vr!(["^0.22.1", ">=0.23.0-alpha.3",]),
            unaffected: Vec::new(),
        };

        for version in v!(["0.23.0-alpha.4", "0.23.0-alpha.5"]) {
            assert!(!super::is_affected(&vs, &version));
        }

        // tokio-rustls - RUSTSEC-2020-0019
        let vs = super::model::Versions {
            patched: vr!([">=0.12.3, <0.13.0", ">=0.13.1"]),
            unaffected: vr!(["<0.12"]),
        };

        for version in v!([
            "0.12.0-alpha.1",
            "0.12.0-alpha.2",
            "0.12.0-alpha.3",
            "0.12.0-alpha.4",
            "0.12.0-alpha.5",
            "0.12.0-alpha.6",
            "0.12.0-alpha.7",
            "0.12.0-alpha.8",
        ]) {
            assert!(!super::is_affected(&vs, &version), "{version}");
        }

        // actix-http - RUSTSEC-2021-0081
        let vs = super::model::Versions {
            patched: vr!(["^2.2.1", ">=3.0.0-beta.9"]),
            unaffected: Vec::new(),
        };

        for version in v!([
            "3.0.0-beta.10",
            "3.0.0-beta.11",
            "3.0.0-beta.12",
            "3.0.0-beta.13",
            "3.0.0-beta.14",
            "3.0.0-beta.15",
            "3.0.0-beta.16",
            "3.0.0-beta.17",
            "3.0.0-beta.18",
            "3.0.0-beta.19",
        ]) {
            assert!(!super::is_affected(&vs, &version), "{version}");
        }

        for version in v!([
            "2.0.0-alpha.1",
            "2.0.0-alpha.2",
            "2.0.0-alpha.3",
            "2.0.0-alpha.4",
            "2.0.0-beta.1",
            "2.0.0-beta.2",
            "2.0.0-beta.3",
            "2.0.0-beta.4",
            // This version doesn't actually exist it is here to ensure that pre-releases are not considered as patched
            // even if they match the major, minor, and patch versions
            "2.2.1-alpha.1",
            "3.0.0-beta.8",
        ]) {
            assert!(super::is_affected(&vs, &version), "{version}");
        }

        // Note there is no case of patched or unaffected versions using `~` in the official rustsec advisory DB, so the
        // following checks are just based on rustsec's own unit tests
        fn assert_tilde(
            vs: Vec<semver::VersionReq>,
            versions: impl Iterator<Item = semver::Version>,
        ) {
            let vs = super::model::Versions {
                patched: vs,
                unaffected: Vec::new(),
            };

            for version in versions {
                assert!(!super::is_affected(&vs, &version), "{version}");
            }
        }

        assert_tilde(vr!(["~1.2.3"]), v!(["1.2.3", "1.2.999"]));
        assert_tilde(vr!(["~1.2"]), v!(["1.2.0", "1.2.3", "1.2.999"]));
        assert_tilde(
            vr!(["~1"]),
            v!(["1.0.0", "1.2.0", "1.2.3", "1.2.999", "1.3.0", "1.99.999"]),
        );
    }

    #[test]
    fn emits_one_serialized_report_per_db() {
        use super::{AdvisoryDb, Database, DbSet, Report};
        use crate::{PathBuf, advisories::cfg::Config, diag::Files};
        use crate::{UnvalidatedConfig, cfg::ValidationContext};
        use std::fs;

        let dir = tempfile::tempdir().unwrap();
        let db_dir = PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        let crates_dir = db_dir.join("crates/vuln-crate");
        fs::create_dir_all(&crates_dir).unwrap();

        let write_adv = |name: &str, body: &str| {
            let path = crates_dir.join(name);
            fs::write(&path, body).unwrap();
        };

        write_adv(
            "RUSTSEC-2024-0001.md",
            "```toml\n[advisory]\nid = \"RUSTSEC-2024-0001\"\npackage = \"vuln-crate\"\ndate = \"2024-01-01\"\n[versions]\npatched = [\">= 2.0.0\"]\n```\n\n# First advisory\n\nDetails.\n",
        );
        write_adv(
            "RUSTSEC-2024-0002.md",
            "```toml\n[advisory]\nid = \"RUSTSEC-2024-0002\"\npackage = \"vuln-crate\"\ndate = \"2024-01-02\"\ninformational = \"unmaintained\"\n[versions]\npatched = []\n```\n\n# Second advisory\n\nDetails.\n",
        );
        write_adv(
            "RUSTSEC-2024-0003.md",
            "```toml\n[advisory]\nid = \"RUSTSEC-2024-0003\"\npackage = \"vuln-crate\"\ndate = \"2024-01-03\"\nwithdrawn = \"2024-01-04\"\n[versions]\npatched = [\">= 2.0.0\"]\n```\n\n# Withdrawn advisory\n\nDetails.\n",
        );

        let db = Database::open(&db_dir).unwrap();
        let db_set = DbSet {
            dbs: vec![AdvisoryDb {
                url: url::Url::parse(super::DEFAULT_URL).unwrap(),
                db,
                path: db_dir,
                fetch_time: jiff::Timestamp::UNIX_EPOCH,
            }],
            lock: None,
        };

        let mut files = Files::new();
        let cfg_id = files.add("deny.toml", String::new());
        let mut diags = Vec::new();
        let cfg = Config::default().validate(ValidationContext {
            cfg_id,
            files: &mut files,
            diagnostics: &mut diags,
        });

        let make_krates = |krate_name: &str| {
            let kb = krates::Builder::new();
            let id =
                format!("registry+https://github.com/rust-lang/crates.io-index#{krate_name}@1.0.0");
            let mut md = serde_json::json!({
                "packages": [{
                    "name": krate_name,
                    "version": "1.0.0",
                    "id": id,
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "dependencies": [],
                    "targets": [],
                    "features": {},
                    "manifest_path": format!("/tmp/{krate_name}/Cargo.toml"),
                }],
                "workspace_members": [id],
                "workspace_default_members": [],
                "resolve": {
                    "nodes": [{
                        "id": id,
                        "dependencies": [],
                        "deps": [],
                        "features": [],
                    }],
                    "root": id,
                },
                "target_directory": "/tmp/target",
                "version": 1,
                "workspace_root": "/tmp",
            });
            let metadata: krates::cm::Metadata = serde_json::from_value(md.take()).unwrap();
            kb.build_with_metadata(metadata, |_| {}).unwrap()
        };

        // Multiple matched advisories in one DB should emit a single combined report
        let krates_hit = make_krates("vuln-crate");
        let report_hit = Report::generate(&cfg, &db_set, &krates_hit, true);
        assert_eq!(report_hit.serialized_reports.len(), 1);
        let ser = &report_hit.serialized_reports[0];
        assert_eq!(ser["vulnerabilities"].as_array().unwrap().len(), 1);
        assert_eq!(ser["warnings"]["unmaintained"].as_array().unwrap().len(), 1);

        // Zero matched advisories in one DB should still emit one empty report
        let krates_miss = make_krates("clean-crate");
        let report_miss = Report::generate(&cfg, &db_set, &krates_miss, true);
        assert_eq!(report_miss.serialized_reports.len(), 1);
        let ser = &report_miss.serialized_reports[0];
        assert!(ser["vulnerabilities"].as_array().unwrap().is_empty());
        assert!(ser["warnings"].as_object().unwrap().is_empty());
    }
}
