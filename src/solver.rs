//! solver.rs — the dependency resolver.
//!
//! A compact conflict-driven backtracking solver that runs *directly on the
//! memory-mapped index*: candidate lists and dependency edges are plain
//! `&[CandRec]` / `&[DepRec]` slices cast straight out of the mmap — no
//! copying, no ID translation, no per-edge heap allocation.
//!
//! Design notes:
//! * The decision stack (`pkg, candidate`) is the *only* state; the
//!   requirement map is replayed from it after every push/pop, which keeps
//!   backtracking trivially correct (no snapshots to corrupt).
//! * Every clause carries a [`Origin`] (`Root` / `Dep(decision)`) so conflicts
//!   print the exact chain that produced them.
//! * Each conflict learns a *nogood* — the decision set that caused it — and
//!   any future decision set containing a nogood is pruned: the useful core
//!   of CDCL learning without a full clause database.
//! * Candidate order: newest non-yanked version first. Package selection
//!   uses minimum-remaining-values (fewest candidates first), ties broken by
//!   name for deterministic output.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use crate::index::{CandRec, DepRec, IndexView, DEP_OPTIONAL};
use crate::manifest::{DepKind, Manifest};
use crate::semver::{Platform, Range};

// ===========================================================================
// Public types
// ===========================================================================

#[derive(Debug, Clone)]
pub struct SolveOptions {
    pub platform: Platform,
    /// Include the root manifest's `[dev-dependencies]`.
    pub include_dev: bool,
    /// Include the root manifest's `[build-dependencies]`.
    pub include_build: bool,
    /// Extra root features beyond `default`.
    pub features: Vec<String>,
    /// Honour `default-features` on root dependencies.
    pub default_features: bool,
}

impl Default for SolveOptions {
    fn default() -> Self {
        SolveOptions {
            platform: Platform::host(),
            include_dev: false,
            include_build: false,
            features: Vec::new(),
            default_features: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedPkg {
    pub name: String,
    pub version: String,
    pub pkg: u32,
    /// Local candidate index within the package's candidate range.
    pub cand: usize,
    pub url: String,
    pub cksum: String,
    /// Enabled feature names (sorted).
    pub features: Vec<String>,
    /// Who asked for this package (labels, sorted, deduplicated).
    pub required_by: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SolveStats {
    pub decisions: usize,
    pub backtracks: usize,
    pub conflicts: usize,
    pub nogoods: usize,
    pub candidates_inspected: usize,
    pub replays: usize,
}

#[derive(Debug, Clone)]
pub struct Resolution {
    /// Sorted by package name.
    pub packages: Vec<ResolvedPkg>,
    /// Indices into `packages`, dependencies before dependents.
    pub install_order: Vec<usize>,
    pub stats: SolveStats,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolveErrorKind {
    PackageNotFound { name: String, req: String },
    Conflict { reason: String },
    BadRequirement { text: String, msg: String },
}

#[derive(Debug, Clone)]
pub struct SolveError {
    pub kind: SolveErrorKind,
    /// Conflict chain: "root requires X ^1.0" → "X 1.0.0 requires Y ^2.0" → …
    pub chain: Vec<String>,
}

impl fmt::Display for SolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            SolveErrorKind::PackageNotFound { name, req } => {
                write!(f, "no package '{name}' matches requirement '{req}' in the index")
            }
            SolveErrorKind::Conflict { reason } => write!(f, "conflict: {reason}"),
            SolveErrorKind::BadRequirement { text, msg } => {
                write!(f, "bad requirement '{text}': {msg}")
            }
        }
    }
}

impl std::error::Error for SolveError {}

// ===========================================================================
// Internal types
// ===========================================================================

/// Why a requirement exists — attached to every clause so conflicts can be
/// explained without re-deriving anything.
#[derive(Debug, Clone)]
struct Origin {
    /// Index into the decision stack (`None` = root manifest).
    decision: Option<usize>,
    label: String,
}

/// A requirement seeded from the root manifest (replayed on every rebuild).
#[derive(Debug, Clone)]
struct SeededReq {
    pkg: u32,
    range: Range,
    label: String,
    features: Vec<String>,
    default_on: bool,
}

#[derive(Debug, Default, Clone)]
struct ReqEntry {
    ranges: Vec<(Range, Origin)>,
    /// Local candidate index once decided.
    decided: Option<usize>,
    decision_index: Option<usize>,
    /// Feature names requested by parents.
    requested: BTreeSet<String>,
    /// Whether at least one parent left default features on.
    default_on: bool,
    /// Dep indices already activated (or permanently skipped).
    activated: SmallSet,
    required_by: Vec<String>,
}

/// Small sorted set of dep indices — packages have few deps, so a vec beats
/// a hash set for both memory and cache behaviour.
#[derive(Debug, Default, Clone)]
struct SmallSet(Vec<u32>);

impl SmallSet {
    fn insert(&mut self, v: u32) -> bool {
        match self.0.binary_search(&v) {
            Ok(_) => false,
            Err(pos) => {
                self.0.insert(pos, v);
                true
            }
        }
    }
    fn contains(&self, v: u32) -> bool {
        self.0.binary_search(&v).is_ok()
    }
}

#[derive(Debug, Clone)]
struct Decision {
    pkg: u32,
    /// Local candidate index.
    cand: usize,
}

#[derive(Debug)]
struct Conflict {
    /// Decision indices whose consequences produced the conflict.
    involved: Vec<usize>,
    /// Human-readable explanation chain.
    chain: Vec<String>,
    /// True when no decision can be blamed (root-only conflict): the
    /// problem is genuinely unsolvable.
    fatal: bool,
}

// ===========================================================================
// Entry point
// ===========================================================================

pub fn solve(
    index: &IndexView,
    root: &Manifest,
    opts: &SolveOptions,
) -> Result<Resolution, SolveError> {
    let seed = build_seed(index, root, opts)?;
    let mut decisions: Vec<Decision> = Vec::new();
    let mut nogoods: Vec<Vec<(u32, usize)>> = Vec::new();
    let mut stats = SolveStats::default();

    loop {
        stats.replays += 1;
        let reqs = match replay(index, &seed, &decisions, &opts.platform, &mut stats) {
            Ok(r) => r,
            Err(conflict) => {
                match learn_and_backtrack(
                    &mut decisions,
                    &mut nogoods,
                    conflict,
                    index,
                    &seed,
                    &opts.platform,
                    &mut stats,
                ) {
                    Ok(()) => continue,
                    Err(chain) => return Err(unsolvable(chain)),
                }
            }
        };

        if reqs.values().all(|e| e.decided.is_some()) {
            return finish(index, &opts.platform, reqs, &decisions, stats);
        }

        // MRV: fewest viable candidates first; ties broken by name so the
        // whole run is deterministic.
        let mut names: Vec<(u32, String)> = reqs
            .iter()
            .filter(|(_, e)| e.decided.is_none())
            .map(|(p, _)| (*p, index.pkg_name(*p).to_string()))
            .collect();
        names.sort_by(|a, b| a.1.cmp(&b.1));

        let mut best: Option<(u32, Vec<usize>)> = None;
        let mut best_count = usize::MAX;
        for (pkg, _) in &names {
            let entry = &reqs[pkg];
            let cands = viable(index, *pkg, entry, &decisions, &nogoods);
            stats.candidates_inspected += cands.len();
            if cands.len() < best_count {
                best_count = cands.len();
                best = Some((*pkg, cands));
            }
            if best_count == 0 {
                break;
            }
        }

        let (pkg, cands) = match best {
            Some(b) => b,
            None => {
                // Nothing undecided but not everything decided: corrupt state.
                return Err(unsolvable(vec!["internal: incomplete resolution".into()]));
            }
        };

        if cands.is_empty() {
            // Conflict: no version of `pkg` satisfies all of its clauses.
            let entry = &reqs[&pkg];
            let name = index.pkg_name(pkg);
            let mut involved = Vec::new();
            let mut chain = Vec::new();
            for (_, origin) in &entry.ranges {
                chain.push(origin.label.clone());
                if let Some(d) = origin.decision {
                    if !involved.contains(&d) {
                        involved.push(d);
                    }
                }
            }
            chain.push(format!("no version of {name} satisfies all of the above"));
            let conflict =
                Conflict { fatal: involved.is_empty(), involved, chain };
            match learn_and_backtrack(
                &mut decisions,
                &mut nogoods,
                conflict,
                index,
                &seed,
                &opts.platform,
                &mut stats,
            ) {
                Ok(()) => continue,
                Err(chain) => return Err(unsolvable(chain)),
            }
        }

        decisions.push(Decision { pkg, cand: cands[0] });
        stats.decisions += 1;
    }
}

fn unsolvable(chain: Vec<String>) -> SolveError {
    let reason = chain
        .last()
        .cloned()
        .unwrap_or_else(|| "no solution".into());
    SolveError { kind: SolveErrorKind::Conflict { reason }, chain }
}

// ===========================================================================
// Root seeding
// ===========================================================================

fn build_seed(
    index: &IndexView,
    root: &Manifest,
    opts: &SolveOptions,
) -> Result<Vec<SeededReq>, SolveError> {
    let mut requested: Vec<String> = opts.features.clone();
    requested.push("default".to_string());
    let enabled = root.expand_features(&requested);

    let mut seed = Vec::new();
    for dep in &root.deps {
        match dep.kind {
            DepKind::Normal => {}
            DepKind::Dev if opts.include_dev => {}
            DepKind::Build if opts.include_build => {}
            _ => continue,
        }
        if !dep.marker.matches(&opts.platform) {
            continue;
        }
        if dep.optional && !enabled.contains(&dep.name) {
            continue;
        }
        let range = Range::parse(&dep.req).map_err(|e| SolveError {
            kind: SolveErrorKind::BadRequirement {
                text: format!("{} = \"{}\"", dep.name, dep.req),
                msg: e.0,
            },
            chain: vec![],
        })?;
        let pkg = index.find_pkg(&dep.name).ok_or_else(|| SolveError {
            kind: SolveErrorKind::PackageNotFound {
                name: dep.name.clone(),
                req: dep.req.clone(),
            },
            chain: vec![format!("root requires {} {}", dep.name, dep.req)],
        })?;
        let label = format!("root requires {} {}", dep.name, dep.req);
        // `--features x` requests `x` of every direct dependency.
        let mut features = dep.features.clone();
        for f in &opts.features {
            if !features.contains(f) {
                features.push(f.clone());
            }
        }
        seed.push(SeededReq {
            pkg,
            range,
            label: label.clone(),
            features,
            default_on: dep.default_features && opts.default_features,
        });
    }
    Ok(seed)
}

// ===========================================================================
// Replay: (seed + decisions) -> requirement map, via fixpoint activation
// ===========================================================================

fn replay(
    index: &IndexView,
    seed: &[SeededReq],
    decisions: &[Decision],
    platform: &Platform,
    stats: &mut SolveStats,
) -> Result<HashMap<u32, ReqEntry>, Conflict> {
    let mut reqs: HashMap<u32, ReqEntry> = HashMap::new();

    for s in seed {
        let e = reqs.entry(s.pkg).or_default();
        e.ranges.push((
            s.range.clone(),
            Origin { decision: None, label: s.label.clone() },
        ));
        e.default_on |= s.default_on;
        for f in &s.features {
            e.requested.insert(f.clone());
        }
        e.required_by.push(s.label.clone());
    }

    loop {
        let mut changed = false;

        for (i, d) in decisions.iter().enumerate() {
            // --- decide this package ------------------------------------
            if reqs.get(&d.pkg).and_then(|e| e.decision_index) != Some(i) {
                let entry = reqs.entry(d.pkg).or_default();
                let cand: &CandRec = match index.cand_range(d.pkg).get(d.cand) {
                    Some(c) => c,
                    None => {
                        return Err(Conflict {
                            involved: vec![i],
                            chain: vec![format!(
                                "corrupt index: bad candidate for {}",
                                index.pkg_name(d.pkg)
                            )],
                            fatal: false,
                        })
                    }
                };
                let version = index.cand_version(cand);
                for (range, origin) in &entry.ranges {
                    if !range.matches(&version) {
                        let mut involved = vec![i];
                        if let Some(o) = origin.decision {
                            if !involved.contains(&o) {
                                involved.push(o);
                            }
                        }
                        let mut chain = vec![origin.label.clone()];
                        chain.push(format!(
                            "{} {} does not satisfy the requirement above",
                            index.pkg_name(d.pkg),
                            version
                        ));
                        let fatal = origin.decision.is_none() && involved.len() == 1;
                        return Err(Conflict { involved, chain, fatal });
                    }
                }
                entry.decided = Some(d.cand);
                entry.decision_index = Some(i);
                changed = true;
            }

            // --- activate this package's dependency edges ---------------
            let decided = match reqs.get(&d.pkg).and_then(|e| e.decided) {
                Some(c) => c,
                None => continue,
            };
            let cand = &index.cand_range(d.pkg)[decided];
            let enabled = {
                let e = &reqs[&d.pkg];
                enabled_features(index, cand, e)
            };

            for (di, dep) in index.cand_deps(cand).iter().enumerate() {
                if reqs[&d.pkg].activated.contains(di as u32) {
                    continue;
                }
                if !marker_ok(index, dep, platform) || dep_kind(dep) != DepKind::Normal {
                    // Marker/kind never change: skip permanently.
                    reqs.get_mut(&d.pkg).unwrap().activated.insert(di as u32);
                    continue;
                }
                if dep.flags & DEP_OPTIONAL != 0 {
                    let dep_name = index.pkg_name(dep.pkg);
                    if !enabled.contains(dep_name) {
                        continue; // may become active if features grow later
                    }
                }
                activate(index, &mut reqs, i, d, di, dep, stats)?;
                reqs.get_mut(&d.pkg).unwrap().activated.insert(di as u32);
                changed = true;
            }
        }

        if !changed {
            break;
        }
    }

    Ok(reqs)
}

fn activate(
    index: &IndexView,
    reqs: &mut HashMap<u32, ReqEntry>,
    decision_idx: usize,
    d: &Decision,
    _dep_idx: usize,
    dep: &DepRec,
    _stats: &mut SolveStats,
) -> Result<(), Conflict> {
    let target_name = index.pkg_name(dep.pkg);
    let from_name = index.pkg_name(d.pkg);
    let from_cand = &index.cand_range(d.pkg)[d.cand];
    let from_version = index.cand_version_str(from_cand);
    let req_text = index.dep_req(dep);
    let label = format!(
        "{from_name} {from_version} requires {target_name} {req_text}"
    );

    if dep.pkg == u32::MAX {
        return Err(Conflict {
            involved: vec![decision_idx],
            chain: vec![format!("corrupt index: unresolved dependency '{target_name}'")],
            fatal: false,
        });
    }

    let range = Range::parse(req_text).map_err(|e| Conflict {
        involved: vec![decision_idx],
        chain: vec![format!("{label}: {}", e.0)],
        fatal: false,
    })?;

    // Consistency check against an already-decided target.
    if let Some(existing) = reqs.get(&dep.pkg) {
        if let Some(dc) = existing.decided {
            let target_cand = &index.cand_range(dep.pkg)[dc];
            let tv = index.cand_version(target_cand);
            if !range.matches(&tv) {
                let mut involved = vec![decision_idx];
                if let Some(o) = existing.decision_index {
                    if !involved.contains(&o) {
                        involved.push(o);
                    }
                }
                let mut chain = existing
                    .ranges
                    .iter()
                    .map(|(_, or)| or.label.clone())
                    .collect::<Vec<_>>();
                chain.push(label.clone());
                chain.push(format!(
                    "{target_name} {tv} is required but does not satisfy one of the requirements above"
                ));
                return Err(Conflict { involved, chain, fatal: false });
            }
        }
    }

    let entry = reqs.entry(dep.pkg).or_default();
    entry.ranges.push((range, Origin { decision: Some(decision_idx), label: label.clone() }));
    entry.default_on |= !dep_no_default_features(dep);
    for f in index.dep_features(dep).split(',') {
        let f = f.trim();
        if !f.is_empty() {
            entry.requested.insert(f.to_string());
        }
    }
    entry.required_by.push(label);
    Ok(())
}

fn marker_ok(index: &IndexView, dep: &DepRec, platform: &Platform) -> bool {
    let text = index.dep_marker(dep);
    if text.is_empty() {
        return true;
    }
    match crate::semver::Marker::parse(text) {
        Ok(m) => m.matches(platform),
        Err(_) => true, // tolerate unknown marker syntax (don't hide deps)
    }
}

fn dep_kind(dep: &DepRec) -> DepKind {
    if dep.flags & crate::index::DEP_DEV != 0 {
        DepKind::Dev
    } else if dep.flags & crate::index::DEP_BUILD != 0 {
        DepKind::Build
    } else {
        DepKind::Normal
    }
}

fn dep_no_default_features(dep: &DepRec) -> bool {
    dep.flags & crate::index::DEP_NO_DEFAULT_FEATURES != 0
}

// ===========================================================================
// Feature expansion
// ===========================================================================

/// Expand the requested feature set for a decided candidate using the
/// `name|member,member;name2|…` blob stored in the index string pool.
fn enabled_features(index: &IndexView, cand: &CandRec, entry: &ReqEntry) -> BTreeSet<String> {
    let mut stack: Vec<String> = entry.requested.iter().cloned().collect();
    if entry.default_on {
        stack.push("default".to_string());
    }

    // Parse the feature blob once per call (packages have few features).
    let blob = index.cand_features(cand);
    let table: Vec<(&str, Vec<&str>)> = blob
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|pair| match pair.split_once('|') {
            Some((n, m)) => (n, m.split(',').filter(|x| !x.is_empty()).collect()),
            None => (pair, Vec::new()),
        })
        .collect();

    let mut enabled: BTreeSet<String> = BTreeSet::new();
    while let Some(f) = stack.pop() {
        if !enabled.insert(f.clone()) {
            continue;
        }
        if let Some((_, members)) = table.iter().find(|(n, _)| *n == f) {
            for m in members {
                let m = m.strip_prefix("dep:").unwrap_or(m);
                stack.push(m.to_string());
            }
        }
    }
    enabled
}

// ===========================================================================
// Candidate enumeration + nogood pruning
// ===========================================================================

/// Viable candidates for `pkg` under `entry`'s clauses, newest first,
/// with nogood-pruning applied.
fn viable(
    index: &IndexView,
    pkg: u32,
    entry: &ReqEntry,
    decisions: &[Decision],
    nogoods: &[Vec<(u32, usize)>],
) -> Vec<usize> {
    let mut out = Vec::new();
    for (i, c) in index.cand_range(pkg).iter().enumerate().rev() {
        if c.flags & crate::index::CAND_YANKED != 0 {
            continue;
        }
        let v = index.cand_version(c);
        if !entry.ranges.iter().all(|(r, _)| r.matches(&v)) {
            continue;
        }
        if nogood_blocks(nogoods, decisions, pkg, i) {
            continue;
        }
        out.push(i);
    }
    out
}

/// Does adding `(pkg, i)` complete any learned nogood?
fn nogood_blocks(
    nogoods: &[Vec<(u32, usize)>],
    decisions: &[Decision],
    pkg: u32,
    i: usize,
) -> bool {
    nogoods.iter().any(|n| {
        n.iter().all(|e| {
            *e == (pkg, i)
                || decisions.iter().any(|d| d.pkg == e.0 && d.cand == e.1)
        })
    })
}

// ===========================================================================
// Conflict learning + backtracking
// ===========================================================================

/// Learn a nogood from `conflict` and rewind the decision stack to the most
/// recent blamed decision, trying its next candidate.
///
/// Returns `Ok(())` when the stack was rewound, or `Err(chain)` when the
/// search space is exhausted (unsolvable).
fn learn_and_backtrack(
    decisions: &mut Vec<Decision>,
    nogoods: &mut Vec<Vec<(u32, usize)>>,
    conflict: Conflict,
    index: &IndexView,
    seed: &[SeededReq],
    platform: &Platform,
    stats: &mut SolveStats,
) -> Result<(), Vec<String>> {
    stats.conflicts += 1;
    if conflict.fatal {
        return Err(conflict.chain);
    }

    // --- learn: the blamed decision set is a nogood ---------------------
    let mut involved: Vec<usize> = conflict
        .involved
        .iter()
        .copied()
        .filter(|i| *i < decisions.len())
        .collect();
    involved.sort_unstable();
    involved.dedup();

    if let Some(&max) = involved.last() {
        let mut nogood: Vec<(u32, usize)> = involved
            .iter()
            .map(|&i| (decisions[i].pkg, decisions[i].cand))
            .collect();
        nogood.sort_unstable();
        nogood.dedup();
        if !nogoods.contains(&nogood) {
            nogoods.push(nogood);
            stats.nogoods += 1;
        }

        // --- rewind to the most recent blamed decision ------------------
        let mut k = max;
        loop {
            stats.backtracks += 1;
            let old = decisions[k].clone();

            // Rebuild the requirement map for the prefix before `old`.
            let reqs = match replay(index, seed, &decisions[..k], platform, stats) {
                Ok(r) => r,
                Err(c) => return Err(c.chain),
            };
            let entry = match reqs.get(&old.pkg) {
                Some(e) if e.decided.is_none() => e,
                _ => {
                    if k == 0 {
                        return Err(conflict.chain);
                    }
                    k -= 1;
                    continue;
                }
            };

            // Candidates for the same package, in preference order, skipping
            // anything blocked by a learned nogood.
            let order = viable(index, old.pkg, entry, &decisions[..k], nogoods);
            let pos = order.iter().position(|&c| c == old.cand);
            let next = match pos {
                Some(p) => order.iter().skip(p + 1).next().copied(),
                // The old candidate is no longer viable under this prefix
                // (clauses changed) — any viable one is a fine substitute.
                None => order.first().copied().filter(|&c| c != old.cand),
            };

            if let Some(c) = next {
                decisions.truncate(k);
                decisions.push(Decision { pkg: old.pkg, cand: c });
                return Ok(());
            }

            if k == 0 {
                return Err(conflict.chain);
            }
            k -= 1;
        }
    }

    Err(conflict.chain)
}

// ===========================================================================
// Result construction
// ===========================================================================

fn finish(
    index: &IndexView,
    platform: &Platform,
    reqs: HashMap<u32, ReqEntry>,
    decisions: &[Decision],
    stats: SolveStats,
) -> Result<Resolution, SolveError> {
    let mut packages = Vec::with_capacity(reqs.len());
    let mut active: HashMap<u32, Vec<u32>> = HashMap::new();

    for d in decisions {
        let entry = &reqs[&d.pkg];
        let cand_idx = entry.decided.expect("all decided");
        let cand = &index.cand_range(d.pkg)[cand_idx];
        let enabled = enabled_features(index, cand, entry);

        // Record active edges for topological ordering.
        let mut edges = Vec::new();
        for dep in index.cand_deps(cand) {
            if !marker_ok(index, dep, platform)
                || dep_kind(dep) != DepKind::Normal
            {
                continue;
            }
            if dep.flags & DEP_OPTIONAL != 0
                && !enabled.contains(index.pkg_name(dep.pkg))
            {
                continue;
            }
            if reqs.contains_key(&dep.pkg) {
                edges.push(dep.pkg);
            }
        }
        edges.sort_unstable();
        edges.dedup();
        active.insert(d.pkg, edges);

        let mut required_by = entry.required_by.clone();
        required_by.sort();
        required_by.dedup();

        packages.push(ResolvedPkg {
            name: index.pkg_name(d.pkg).to_string(),
            version: index.cand_version_str(cand),
            pkg: d.pkg,
            cand: cand_idx,
            url: index.cand_url(cand).to_string(),
            cksum: index.cand_cksum(cand).to_string(),
            features: enabled.into_iter().collect(),
            required_by,
        });
    }
    packages.sort_by(|a, b| a.name.cmp(&b.name));

    // Topological order (dependencies first) via iterative DFS.
    let mut install_order = Vec::with_capacity(packages.len());
    let mut visited: BTreeSet<u32> = BTreeSet::new();
    let pos: HashMap<u32, usize> =
        packages.iter().enumerate().map(|(i, p)| (p.pkg, i)).collect();
    for p in &packages {
        if visited.contains(&p.pkg) {
            continue;
        }
        let mut stack = vec![(p.pkg, false)];
        while let Some((pkg, expanded)) = stack.pop() {
            if expanded {
                if let Some(&i) = pos.get(&pkg) {
                    if !install_order.contains(&i) {
                        install_order.push(i);
                    }
                }
                continue;
            }
            if !visited.insert(pkg) {
                continue;
            }
            stack.push((pkg, true));
            if let Some(edges) = active.get(&pkg) {
                for &e in edges.iter().rev() {
                    if !visited.contains(&e) {
                        stack.push((e, false));
                    }
                }
            }
        }
    }
    // Any package missed (isolated) goes in name order.
    for i in 0..packages.len() {
        if !install_order.contains(&i) {
            install_order.push(i);
        }
    }

    Ok(Resolution { packages, install_order, stats })
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::{CandInput, DepInput, IndexBuilder};

    fn dep(name: &str, req: &str) -> DepInput {
        DepInput {
            name: name.into(),
            req: req.into(),
            optional: false,
            kind: DepKind::Normal,
            marker: String::new(),
            features: String::new(),
            default_features: true,
        }
    }

    fn cand(version: &str, deps: Vec<DepInput>) -> CandInput {
        CandInput {
            version: version.into(),
            deps,
            url: format!("http://reg/{version}.skdp"),
            cksum: format!("{:064x}", version.len()),
            yanked: false,
            features: vec![],
        }
    }

    fn view(build: impl FnOnce(&mut IndexBuilder)) -> IndexView {
        let mut b = IndexBuilder::new();
        build(&mut b);
        IndexView::from_bytes(b.build().unwrap()).unwrap()
    }

    fn manifest(deps: &str) -> Manifest {
        Manifest::parse(&format!("[package]\nname=\"root\"\nversion=\"0.1.0\"\n[dependencies]\n{deps}\n"))
            .unwrap()
    }

    fn names(r: &Resolution) -> Vec<String> {
        r.packages.iter().map(|p| format!("{}@{}", p.name, p.version)).collect()
    }

    #[test]
    fn simple_chain() {
        let idx = view(|b| {
            b.add_package("a", cand("1.2.0", vec![dep("b", "^1.0")]));
            b.add_package("b", cand("1.5.0", vec![dep("c", "~2.0")]));
            b.add_package("c", cand("2.0.1", vec![]));
            b.add_package("c", cand("2.1.0", vec![]));
            b.add_package("c", cand("3.0.0", vec![]));
        });
        let m = manifest("a = \"^1.0\"");
        let r = solve(&idx, &m, &SolveOptions::default()).unwrap();
        assert_eq!(names(&r), vec!["a@1.2.0", "b@1.5.0", "c@2.0.1"]);
        // install order: c, b, a
        let order: Vec<&str> = r
            .install_order
            .iter()
            .map(|&i| r.packages[i].name.as_str())
            .collect();
        assert_eq!(order, vec!["c", "b", "a"]);
    }

    #[test]
    fn backtracks_to_consistent_assignment() {
        // p 1.1.0 pulls r ^1; p 1.0.0 pulls nothing; q pulls r ^2.
        // Newest-first p 1.1.0 fails, so the solver must backtrack.
        let idx = view(|b| {
            b.add_package("p", cand("1.1.0", vec![dep("r", "^1")]));
            b.add_package("p", cand("1.0.0", vec![]));
            b.add_package("q", cand("1.0.0", vec![dep("r", "^2")]));
            b.add_package("r", cand("1.0.0", vec![]));
            b.add_package("r", cand("2.0.0", vec![]));
        });
        let m = manifest("p = \"^1\"\nq = \"^1\"");
        let r = solve(&idx, &m, &SolveOptions::default()).unwrap();
        assert_eq!(names(&r), vec!["p@1.0.0", "q@1.0.0", "r@2.0.0"]);
        assert!(r.stats.backtracks > 0, "expected at least one backtrack");
        assert!(r.stats.nogoods > 0, "expected nogood learning");
    }

    #[test]
    fn unsolvable_reports_conflict_chain() {
        let idx = view(|b| {
            b.add_package("x", cand("1.0.0", vec![dep("y", "^1")]));
            b.add_package("y", cand("1.0.0", vec![]));
            b.add_package("z", cand("1.0.0", vec![dep("y", "^2")]));
            b.add_package("y", cand("2.0.0", vec![]));
        });
        let m = manifest("x = \"^1\"\nz = \"^1\"");
        let err = solve(&idx, &m, &SolveOptions::default()).unwrap_err();
        match err.kind {
            SolveErrorKind::Conflict { .. } => {}
            other => panic!("expected conflict, got {other:?}"),
        }
        assert!(err.chain.len() >= 2, "chain should explain the conflict: {:?}", err.chain);
        let joined = err.chain.join("\n  ");
        assert!(joined.contains("requires"), "chain: {joined}");
    }

    #[test]
    fn platform_markers_filter_edges() {
        let mut linux_dep = dep("lin", "*");
        linux_dep.marker = "os = \"linux\"".into();
        let mut mac_dep = dep("mac", "*");
        mac_dep.marker = "os = \"macos\"".into();
        let idx = view(|b| {
            b.add_package("base", cand("1.0.0", vec![linux_dep.clone(), mac_dep.clone()]));
            b.add_package("lin", cand("1.0.0", vec![]));
            b.add_package("mac", cand("1.0.0", vec![]));
        });
        let m = manifest("base = \"*\"");

        let mut opts = SolveOptions::default();
        opts.platform = Platform::from_triple("x86_64-unknown-linux-gnu");
        let r = solve(&idx, &m, &opts).unwrap();
        assert_eq!(names(&r), vec!["base@1.0.0", "lin@1.0.0"]);

        opts.platform = Platform::from_triple("aarch64-apple-darwin");
        let r = solve(&idx, &m, &opts).unwrap();
        assert_eq!(names(&r), vec!["base@1.0.0", "mac@1.0.0"]);
    }

    #[test]
    fn optional_deps_follow_features() {
        let mut fast = dep("fastlib", "*");
        fast.optional = true;
        let idx = view(|b| {
            b.add_package(
                "app",
                CandInput {
                    version: "1.0.0".into(),
                    deps: vec![fast],
                    url: "u".into(),
                    cksum: "c".repeat(64),
                    yanked: false,
                    features: vec![
                        ("default".into(), vec!["std".into()]),
                        ("std".into(), vec![]),
                        ("turbo".into(), vec!["fastlib".into()]),
                    ],
                },
            );
            b.add_package("fastlib", cand("2.0.0", vec![]));
        });

        let m = manifest("app = \"^1\"");
        let r = solve(&idx, &m, &SolveOptions::default()).unwrap();
        assert_eq!(names(&r), vec!["app@1.0.0"], "optional dep off by default");

        let mut opts = SolveOptions::default();
        opts.features = vec!["turbo".to_string()];
        let r = solve(&idx, &m, &opts).unwrap();
        assert_eq!(names(&r), vec!["app@1.0.0", "fastlib@2.0.0"]);
        let app = r.packages.iter().find(|p| p.name == "app").unwrap();
        assert!(app.features.contains(&"turbo".to_string()));
        assert!(app.features.contains(&"fastlib".to_string()));
    }

    #[test]
    fn yanked_and_prerelease_are_skipped() {
        let mut y = cand("2.0.0", vec![]);
        y.yanked = true;
        let mut pre = cand("3.0.0-rc.1", vec![]);
        pre.version = "3.0.0-rc.1".into();
        let idx = view(|b| {
            b.add_package("s", cand("1.0.0", vec![]));
            b.add_package("s", y);
            b.add_package("s", pre);
        });
        let m = manifest("s = \"*\"");
        let r = solve(&idx, &m, &SolveOptions::default()).unwrap();
        assert_eq!(names(&r), vec!["s@1.0.0"]);
    }

    #[test]
    fn missing_package_is_a_clear_error() {
        let idx = view(|b| {
            b.add_package("only", cand("1.0.0", vec![]));
        });
        let m = manifest("ghost = \"^1\"");
        let err = solve(&idx, &m, &SolveOptions::default()).unwrap_err();
        match err.kind {
            SolveErrorKind::PackageNotFound { name, .. } => assert_eq!(name, "ghost"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn deterministic_across_runs() {
        let build_idx = || {
            view(|b| {
                b.add_package("a", cand("1.0.0", vec![dep("b", "*"), dep("c", "*")]));
                b.add_package("b", cand("1.0.0", vec![dep("c", "^1")]));
                b.add_package("c", cand("1.0.0", vec![]));
                b.add_package("c", cand("1.1.0", vec![]));
            })
        };
        let m = manifest("a = \"*\"");
        let r1 = solve(&build_idx(), &m, &SolveOptions::default()).unwrap();
        let r2 = solve(&build_idx(), &m, &SolveOptions::default()).unwrap();
        assert_eq!(names(&r1), names(&r2));
        assert_eq!(r1.install_order, r2.install_order);
    }

    #[test]
    fn transitive_features_enable_optional_deps() {
        // `lib` exposes feature `zip -> dep:zipfmt`; parent requests it.
        let mut zipfmt = dep("zipfmt", "*");
        zipfmt.optional = true;
        let mut with_feat = dep("lib", "^1");
        with_feat.features = "zip".to_string();
        let idx = view(|b| {
            b.add_package(
                "lib",
                CandInput {
                    version: "1.0.0".into(),
                    deps: vec![zipfmt],
                    url: "u".into(),
                    cksum: "c".repeat(64),
                    yanked: false,
                    features: vec![("zip".into(), vec!["dep:zipfmt".into()])],
                },
            );
            b.add_package("zipfmt", cand("0.4.0", vec![]));
            b.add_package("top", cand("1.0.0", vec![with_feat]));
        });
        let m = manifest("top = \"*\"");
        let r = solve(&idx, &m, &SolveOptions::default()).unwrap();
        assert_eq!(names(&r), vec!["lib@1.0.0", "top@1.0.0", "zipfmt@0.4.0"]);
    }
}
