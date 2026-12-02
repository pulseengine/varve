//! `varve-serve` — read the documentation a layer carries, copying nothing.
//!
//! The companion to `varve export-docs`. Both answer "where is the
//! documentation for the versions this layer pins", and they answer it
//! differently: `export-docs` writes a copy you can hand to someone, while
//! this reads straight out of the verified store. Nothing is duplicated, and
//! nothing can go stale — when the pin moves, so does what is served.
//!
//! It is a separate binary on purpose. `varve` decides whether a toolchain can
//! be trusted; giving that program a listening socket would widen the surface
//! of exactly the thing whose smallness is the argument (varve#148). Shipping
//! the viewer beside it means one repository, one release and one signature,
//! and a realm can carry it or leave it out.
//!
//! Borrowed deliberately from `criticalup doc`: with one document there is
//! nothing to type. A reader has already said which layer they want by pinning
//! it, and asking them to name the document again is asking twice.

use varve_serve::{
    ask,
    cli::{Cli, Cmd, Format},
    context, docpages, docs,
    harvest::Sandbox,
    http, layers,
};

use anyhow::{Context, bail};
use clap::Parser;
use varve_core::docsexport::DocsPayload;

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Some(topic) = &cli.docs {
        return docs::show(topic);
    }

    // varve#286: this was declared and documented and never read, so
    // `--layer X` served the PIN's documentation. Every path reads it now.
    let layer = cli.layer.as_deref();
    match &cli.command {
        Some(Cmd::Context { format }) => return run_context(layer, *format),
        Some(Cmd::Ask {
            words,
            format,
            limit,
        }) => return run_ask(layer, &words.join(" "), *format, *limit),
        Some(Cmd::Page { doc, path }) => return run_page(layer, doc, path),
        None => {}
    }

    let payloads = collect(layer)?;
    let chosen = varve_core::docsexport::select(&payloads, cli.select.as_deref())
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let label = chosen.title.clone().unwrap_or_else(|| chosen.name.clone());

    if !chosen.format.is_tree() {
        // A PDF is one file. There is nothing to serve out of it and pointing
        // a browser at a single blob is worse than saying so: the reader wants
        // it on disk, which is what the other command is for.
        bail!(
            "{label} is a {} — a single file, not a site, so there is nothing to serve. \
             Write it out instead:\n\n  varve export-docs --out ./doc --select={}{}\n",
            chosen.format.as_str(),
            context::shell_word(&chosen.name),
            context::layer_arg(layer)
        );
    }

    // ONCE, not per request: a .tar.gz is sequential, so reading per request
    // would decompress the whole archive for every page.
    let members =
        varve_core::docsexport::members_of(chosen).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let mut pages = std::collections::BTreeMap::new();
    for m in members {
        if let varve_core::sdkexport::MemberBody::File { bytes, .. } = m.body {
            pages.insert(m.path.trim_start_matches("./").to_string(), bytes);
        }
    }

    let entry = chosen.entry.clone();
    if let Some(e) = &entry {
        // The deposit gate already checked this, so a miss here means the
        // payload and its annotation disagree — worth saying plainly rather
        // than serving a 404 at the front door.
        if !pages.contains_key(e.as_str()) {
            bail!(
                "{label} declares its entry point as {e:?}, and the payload does not contain \
                 it. The bytes verify, so this is not corruption — it is a manifest that \
                 describes a document it does not carry."
            );
        }
    }

    let site = http::Site {
        pages,
        entry,
        label: label.clone(),
    };

    println!(
        "{label} {} ({}) — {} page(s), read from the store, nothing copied",
        chosen.version,
        chosen.format.as_str(),
        site.pages.len()
    );
    if cli.check {
        match &site.entry {
            Some(e) => println!("  entry: {e}"),
            None => println!("  (no declared entry point)"),
        }
        return Ok(());
    }
    let listener = http::bind(cli.port)?;
    println!(
        "  http://127.0.0.1:{}  — ctrl-c to stop",
        listener.local_addr()?.port()
    );
    http::accept_loop(&site, &listener)
}

/// The pinned layer, its verified composition, and each override's tool with
/// its verified source layer (REQ-OVERRIDE-001).
type ResolvedLayers = (
    varve_core::InstalledLayer,
    Vec<varve_core::compose::ComposedLayer>,
    Vec<(String, varve_core::compose::ComposedLayer)>,
);

/// The pinned layer and every layer it composes, each verified.
///
/// Both the viewer and the orientation start here, so there is one answer to
/// "what does this pin contain" (see `tests/follows_composition.rs`).
fn resolve_layers(layer: Option<&str>) -> anyhow::Result<ResolvedLayers> {
    // The BASE root. Named `base` because `effective_root` below maps a base
    // root to a realm partition, and handing it a partition instead nests them.
    let base = varve_core::Store::at(store_root()?);
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    let pin_path = varve_core::discover::find_pin(&cwd).context(
        "no varve.toml found walking up from here — this project pins no layer, so there \
         is no documentation to read",
    )?;
    let mut pin = varve_core::Pin::load(&pin_path)?;
    if let Some(l) = layer {
        // Another layer of the pin's realm and channel, resolved by NAME. The
        // pin's digest names the pin's layer, so it does not travel with it;
        // what is read is still re-verified below like any other layer.
        pin.layer = l
            .parse()
            .map_err(|e| anyhow::anyhow!("--layer {l:?} is not a layer id: {e}"))?;
        pin.digest = None;
    }

    let (store, verifier) = match &pin.realm {
        Some(name) => {
            let realm = varve_core::resolve_realm(&cwd, name)?;
            let s = varve_core::Store::at(realm.effective_root(base.root()));
            // The realm's full trust: a roles realm's layers verify under its
            // LAYER keys, a realm declaring no roles under its root.
            let v = varve_core::PinnedKeyVerifier::from_trust(
                realm.trust().map_err(|e| anyhow::anyhow!(e.to_string()))?,
            );
            (s, v)
        }
        None => {
            let path = std::env::var_os("VARVE_TRUST_ROOT").context(
                "no trust root configured. Pin a realm in varve.toml, or set \
                 VARVE_TRUST_ROOT to the published root key.",
            )?;
            let hex = std::fs::read_to_string(&path)?;
            let bytes = hex_decode(hex.trim())?;
            let v = varve_core::PinnedKeyVerifier::from_public_key_bytes(&bytes)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            (base, v)
        }
    };

    // `resolve` already returns the installed layer the pin names, so asking
    // the store for it again would be a second way to answer one question.
    let resolved = varve_core::resolve(&pin, &store)?;
    let entry = resolved.layer.clone();
    // Re-verified before anything is read: serving the contents of a layer
    // varve cannot vouch for would look authoritative and be worthless.
    // varve#189: the platform this layer was installed for, not the host.
    varve_core::verify_installed(&store, &entry, &verifier, &entry.verify_platform())?;

    // EVERY layer of the composition, not just the pinned one. Reading only
    // the pinned layer's manifest is why this answered "layer 2026.09.1 carries
    // no documentation" on a four-layer composition whose documentation lived
    // in one of the other three — while `varve export-docs`, walking the
    // composition, found it. Two commands disagreeing about what one pin
    // contains is the defect; the walk now lives in varve-core, where both use
    // the same one.
    let trusts = realm_trusts(&cwd)?;
    let own_realm = pin.realm.clone().unwrap_or_else(|| "(this project)".into());
    let layers = varve_core::compose::walk_installed(
        &store,
        &entry,
        &verifier,
        &own_realm,
        &trusts,
        &entry.verify_platform(),
    )
    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    // REQ-OVERRIDE-001: each override's source layer is verified like the
    // pinned one before anything of it is read or run, and travels with the
    // composition so the orientation lists its tool and says MIXED.
    let mut overrides = Vec::with_capacity(resolved.overrides.len());
    for o in &resolved.overrides {
        // `resolve` refused an override installed for another platform, so
        // this is the host's, as the orientation's own check requires.
        varve_core::verify_installed(&store, &o.layer, &verifier, &o.layer.verify_platform())
            .with_context(|| {
                format!(
                    "override {}: layer {} {} does not verify",
                    o.tool, o.layer.layer, o.layer.digest
                )
            })?;
        overrides.push((
            o.tool.clone(),
            varve_core::compose::ComposedLayer {
                store: store.clone(),
                entry: o.layer.clone(),
                realm: own_realm.clone(),
            },
        ));
    }
    if !overrides.is_empty() {
        eprintln!(
            "MIXED toolchain: {}",
            varve_core::overrides::env_value(&resolved.recorded_overrides())
        );
    }
    if layers.len() > 1 {
        eprintln!(
            "following the composition: {} layers — {}",
            layers.len(),
            layers
                .iter()
                .map(|l| format!("{} (realm '{}')", l.entry.layer, l.realm))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok((entry, layers, overrides))
}

/// Every `docs` payload of the pinned layer, verified, with what the producer
/// signed about it.
///
/// This shells out to `varve export-docs`? No — it asks varve-core directly,
/// for the same reason the producer reads `layer.toml` itself: a second
/// implementation of "which payloads does this layer have" is a second thing
/// to keep in step.
fn collect(layer: Option<&str>) -> anyhow::Result<Vec<DocsPayload>> {
    let (entry, layers, _) = resolve_layers(layer)?;
    let out: Vec<DocsPayload> = layers::docs_sources(&layers, &varve_core::host_platform())?
        .into_iter()
        .map(|d| d.payload)
        .collect();
    if out.is_empty() {
        bail!(
            "layer {} carries no documentation{}. `varve inspect` lists every payload it \
             does carry.",
            entry.layer,
            if layers.len() > 1 {
                format!(", nor do the {} layer(s) it composes", layers.len() - 1)
            } else {
                String::new()
            }
        );
    }
    Ok(out)
}

/// The orientation for the pin. Everything is verified before anything is read
/// or run; a failure anywhere returns an error and the caller prints nothing.
fn orient(layer: Option<&str>) -> anyhow::Result<context::Context> {
    let (entry, layers, overrides) = resolve_layers(layer)?;
    // Harvesting RUNS the host's binaries, so the layer must have been
    // verified for the host. One installed for another platform (varve#189)
    // was verified for that platform's payloads, not for the ones run here.
    // Every layer of the composition, not only the pinned one: its tools are
    // run too, and each layer was verified for its own record (review of
    // varve#419).
    let host = varve_core::host_platform();
    // The walk starts with the pinned layer itself.
    debug_assert_eq!(layers.first().map(|l| &l.entry.digest), Some(&entry.digest));
    if let Some((l, plat)) = varve_core::compose::installed_elsewhere(&layers, &host) {
        anyhow::bail!(
            "layer {} was installed for {plat}, not this machine ({host}); `varve-serve \
             context` runs this machine's tools, so it orients only a layer installed for {host}",
            l.entry.layer
        );
    }
    let pinned = layers::pinned(&layers, &overrides, &host)?;
    Ok(context::orient(pinned, &Sandbox::default()).with_layer_override(layer))
}

fn run_context(layer: Option<&str>, format: Format) -> anyhow::Result<()> {
    let ctx = orient(layer)?;
    // One write, after everything succeeded: a half-printed orientation is
    // worse than none.
    print!(
        "{}",
        match format {
            Format::Md => context::render_md(&ctx),
            Format::Json => context::render_json(&ctx),
        }
    );
    Ok(())
}

fn run_ask(layer: Option<&str>, query: &str, format: Format, limit: usize) -> anyhow::Result<()> {
    let ctx = orient(layer)?;
    let units = ask::index(&ctx)?;
    let hits = ask::search(&units, query, limit);
    print!(
        "{}",
        match format {
            Format::Md => ask::render_md(query, &ctx, &hits),
            Format::Json => ask::render_json(query, &ctx, &hits),
        }
    );
    Ok(())
}

fn run_page(layer: Option<&str>, doc: &str, path: &str) -> anyhow::Result<()> {
    let (_, layers, _) = resolve_layers(layer)?;
    let sources = layers::docs_sources(&layers, &varve_core::host_platform())?;
    let Some(source) = sources.iter().find(|d| d.payload.name == doc) else {
        let names: Vec<&str> = sources.iter().map(|d| d.payload.name.as_str()).collect();
        bail!(
            "this pin carries no documentation payload named {doc:?}. It carries: {}.",
            names.join(", ")
        );
    };
    match docpages::read_page(&source.payload, path)? {
        Some(text) => {
            // Page text goes to a terminal or into an agent's context; control
            // characters (an escape sequence in a page) are blanked as they
            // are for harvested help.
            println!("{}", varve_serve::help::clean_block(&text));
            Ok(())
        }
        None => bail!(
            "documentation payload {doc:?} has no page {path:?}. `varve-serve ask` prints the \
             exact `page` command for each hit."
        ),
    }
}

fn hex_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("trust root is not valid hex: odd length");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("trust root is not valid hex"))
        .collect()
}

/// Where the core lives. Mirrors varve's own rule so both programs read the
/// same store: `$VARVE_ROOT`, else `$HOME/.varve`.
fn store_root() -> anyhow::Result<std::path::PathBuf> {
    if let Some(root) = std::env::var_os("VARVE_ROOT") {
        return Ok(std::path::PathBuf::from(root));
    }
    let home = std::env::var_os("HOME").context("HOME is not set and VARVE_ROOT is not set")?;
    Ok(std::path::PathBuf::from(home).join(".varve"))
}

/// Every realm this project can name, mapped to its trust.
///
/// The composition walk verifies each included layer against the trust of the
/// realm its include NAMES, and varve-core does not read varve-realms.toml —
/// resolving them is the caller's job, so that the crate that verifies has no
/// opinion about where trust material lives. A roles realm whose delegation
/// does not verify is left out, so an include naming it is refused rather than
/// quietly judged by its root alone.
fn realm_trusts(
    cwd: &std::path::Path,
) -> anyhow::Result<std::collections::BTreeMap<String, varve_core::keyroles::RealmTrust>> {
    let mut out = std::collections::BTreeMap::new();
    let names = match varve_core::realm::realm_names(cwd) {
        Ok(names) => names,
        // No realms file at all is not an error here: a project pinning no
        // realm composes nothing that needs one, and the walk says so itself
        // if an include names a realm.
        Err(_) => return Ok(out),
    };
    for name in names {
        if let Ok(realm) = varve_core::resolve_realm(cwd, &name) {
            match realm.trust() {
                Ok(trust) => {
                    out.insert(name, trust);
                }
                Err(e) => eprintln!("realm '{name}' left out of the composition: {e}"),
            }
        }
    }
    Ok(out)
}
