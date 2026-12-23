//! Self-update (REQ-UPDATE-001) — updating the updater, without a flag day.
//!
//! The chain: the RUNNING varve verifies the candidate release against the
//! pinned trust root before anything is replaced — old-verifies-new, the
//! same shape as a TUF root rotation. Explicit invocation only: varve makes
//! no network request the user did not command (no phone-home), and any
//! verification failure refuses rather than warns. The one unavoidable TOFU
//! moment is the very first install, established out-of-band (cosign +
//! build provenance); every update after that rides this chain.

use crate::install::VerifyError;
use crate::selfverify::{SelfVerifyError, verify_release_file};

/// What an update check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePlan {
    pub current: String,
    pub latest: String,
    pub archive_name: String,
    pub archive_url: String,
    pub envelope_url: String,
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("release API error: {0}")]
    Api(String),
    #[error("release {tag} carries no asset for platform {platform}")]
    NoAsset { tag: String, platform: String },
    #[error(
        "release {tag} carries no varve-native signed sums (SHA256SUMS.txt.dsse.json) — cannot \
         self-update without it; verify and install manually (cosign) or wait for a signed release"
    )]
    NoEnvelope { tag: String },
    #[error(transparent)]
    Verify(#[from] SelfVerifyError),
    #[error(transparent)]
    Signature(#[from] VerifyError),
    #[error("downloaded archive does not contain a 'varve' binary")]
    NoBinaryInArchive,
    #[error(
        "release {tag} verified, but its varve does not start on this machine ({why}) — nothing \
         was replaced, {dest} is unchanged"
    )]
    DoesNotStart {
        tag: String,
        why: String,
        dest: String,
    },
    #[error("io error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Strictly-parsed x.y.z (a leading `v` is tolerated).
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.strip_prefix('v').unwrap_or(v);
    let mut parts = v.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some((major, minor, patch))
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(c), Some(cur)) => c > cur,
        // Unparseable versions never count as newer — fail closed.
        _ => false,
    }
}

/// Whether the running binary is already the latest release's binary, decided
/// on ARTIFACT IDENTITY rather than self-reported version strings (varve#38).
/// A binary that mis-reports its own version (as v0.14.0 did) would otherwise
/// loop forever: `is_newer` stays true, every check re-installs the same bytes.
/// Comparing digests makes a stale version string degrade to a no-op.
pub fn already_current(running_binary: &[u8], latest_binary: &[u8]) -> bool {
    crate::store::manifest_digest(running_binary) == crate::store::manifest_digest(latest_binary)
}

/// The builds of varve that run on `platform`, best first. On Linux that is the
/// static one, which starts whatever the glibc (REQ-UPDATESTART-001); a release
/// without one has only the gnu build. install.sh chooses the same way.
fn builds_for(platform: &str) -> Vec<String> {
    let fallback = platform.to_string();
    match platform.strip_suffix("-linux-gnu") {
        Some(arch) => vec![format!("{arch}-linux-musl"), fallback],
        None => vec![fallback],
    }
}

/// Ask the release API for the latest tag and locate this platform's assets.
/// `api_latest_url` is the GitHub "latest release" endpoint (or a mirror /
/// test double — the URL changes availability, never acceptance).
pub fn check_latest(
    api_latest_url: &str,
    current_version: &str,
    platform: &str,
) -> Result<Option<UpdatePlan>, UpdateError> {
    let agent = crate::net::agent_builder().build().new_agent();
    let body = agent
        .get(api_latest_url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "varve-self-update")
        .call()
        .map_err(|e| UpdateError::Api(e.to_string()))?
        .body_mut()
        .read_to_string()
        .map_err(|e| UpdateError::Api(e.to_string()))?;
    let json: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| UpdateError::Api(e.to_string()))?;
    let tag = json["tag_name"]
        .as_str()
        .ok_or_else(|| UpdateError::Api("latest release has no tag_name".into()))?
        .to_string();
    if !is_newer(&tag, current_version) {
        return Ok(None);
    }
    let assets = json["assets"].as_array().cloned().unwrap_or_default();
    let find = |name: &str| -> Option<String> {
        assets
            .iter()
            .find(|a| a["name"].as_str() == Some(name))
            .and_then(|a| a["browser_download_url"].as_str())
            .map(str::to_string)
    };
    let (archive_name, archive_url) = builds_for(platform)
        .iter()
        .map(|build| format!("varve-{tag}-{build}.tar.gz"))
        .find_map(|name| find(&name).map(|url| (name, url)))
        .ok_or_else(|| UpdateError::NoAsset {
            tag: tag.clone(),
            platform: platform.to_string(),
        })?;
    let envelope_url = find("SHA256SUMS.txt.dsse.json")
        .ok_or_else(|| UpdateError::NoEnvelope { tag: tag.clone() })?;
    Ok(Some(UpdatePlan {
        current: current_version.to_string(),
        latest: tag,
        archive_name,
        archive_url,
        envelope_url,
    }))
}

/// Extract one file from a gzipped tarball.
pub fn extract_tool_from_targz(bytes: &[u8], tool: &str) -> Result<Vec<u8>, UpdateError> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    for entry in archive.entries().map_err(|e| UpdateError::Io {
        path: "<archive>".into(),
        source: e,
    })? {
        let mut entry = entry.map_err(|e| UpdateError::Io {
            path: "<archive>".into(),
            source: e,
        })?;
        let is_match = entry
            .path()
            .ok()
            .and_then(|p| p.file_name().map(|n| n == tool))
            .unwrap_or(false);
        if is_match {
            let mut out = Vec::new();
            use std::io::Read;
            entry.read_to_end(&mut out).map_err(|e| UpdateError::Io {
                path: tool.into(),
                source: e,
            })?;
            return Ok(out);
        }
    }
    Err(UpdateError::NoBinaryInArchive)
}

/// Download and verify the successor binary WITHOUT installing it — the
/// running varve verifies its successor against the trust root. Returns the
/// verified binary bytes and the archive digest. Splitting this from the write
/// lets the caller decide on artifact identity before touching disk (varve#38).
pub fn fetch_verified_binary(
    plan: &UpdatePlan,
    trust: &crate::keyroles::RealmTrust,
) -> Result<(Vec<u8>, String), UpdateError> {
    let agent = crate::net::agent_builder().build().new_agent();
    let fetch = |url: &str| -> Result<Vec<u8>, UpdateError> {
        agent
            .get(url)
            .header("User-Agent", "varve-self-update")
            .call()
            .map_err(|e| UpdateError::Api(e.to_string()))?
            .body_mut()
            .with_config()
            .limit(8 * 1024 * 1024 * 1024)
            .read_to_vec()
            .map_err(|e| UpdateError::Api(e.to_string()))
    };
    let envelope = fetch(&plan.envelope_url)?;
    let archive = fetch(&plan.archive_url)?;
    let digest = verify_release_file(&plan.archive_name, &archive, &envelope, trust)?;
    let binary = extract_tool_from_targz(&archive, "varve")?;
    Ok((binary, digest))
}

/// Start the successor once. Its bytes are verified by now, so this asks only
/// whether this machine can run them.
fn starts(binary: &std::path::Path) -> Result<(), String> {
    let mut command = std::process::Command::new(binary);
    // Under any other name varve acts as the shim for a tool of that name.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::arg0(&mut command, "varve");
    let out = command
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    let said: Vec<&str> = said.split_whitespace().collect();
    Err(format!("{}: {}", out.status, said.join(" ")))
}

/// Atomically install the already-verified successor `binary` of release `tag`
/// at `dest`, unless it does not start here.
pub fn install_binary(tag: &str, binary: &[u8], dest: &std::path::Path) -> Result<(), UpdateError> {
    let io = |path: &std::path::Path, source: std::io::Error| UpdateError::Io {
        path: path.display().to_string(),
        source,
    };
    // Atomic on the same filesystem: write beside dest, then rename over it.
    // Absolute, because a bare name is started from PATH, not from here.
    let tmp = std::path::absolute(dest)
        .map_err(|e| io(dest, e))?
        .with_extension("varve-update-tmp");
    let installed = (|| {
        write_new(&tmp, binary).map_err(|e| io(&tmp, e))?;
        starts(&tmp).map_err(|why| UpdateError::DoesNotStart {
            tag: tag.to_string(),
            why,
            dest: dest.display().to_string(),
        })?;
        std::fs::rename(&tmp, dest).map_err(|e| io(dest, e))
    })();
    if installed.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    installed
}

/// Write an executable file that did not exist before. A leftover of that
/// name is removed, and a link planted there is not written through.
fn write_new(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    std::io::Write::write_all(&mut file, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// The self-update decision, resolved on ARTIFACT IDENTITY (varve#38).
#[derive(Debug)]
pub enum UpdateDecision {
    /// The API's latest is not newer by version — nothing fetched.
    UpToDate,
    /// The version string says newer, but the verified latest binary is
    /// byte-identical to what is on disk. A no-op — this is what breaks the
    /// mis-reported-version loop.
    AlreadyCurrent { latest: String },
    /// A genuine, verified update is available: the plan, the verified binary
    /// bytes (ready to install), and the archive digest.
    Available {
        plan: UpdatePlan,
        binary: Vec<u8>,
        digest: String,
    },
}

/// Resolve whether an update is needed, deciding on artifact identity rather
/// than self-reported version strings (varve#38). `on_disk` is the current
/// binary's bytes (None if the destination does not yet exist). Fetches and
/// VERIFIES the candidate against the trust root before comparing or offering
/// it, so a reported "available" is always a genuinely-verified update.
pub fn resolve_update(
    api_latest_url: &str,
    current_version: &str,
    platform: &str,
    on_disk: Option<&[u8]>,
    trust: &crate::keyroles::RealmTrust,
) -> Result<UpdateDecision, UpdateError> {
    let Some(plan) = check_latest(api_latest_url, current_version, platform)? else {
        return Ok(UpdateDecision::UpToDate);
    };
    let (binary, digest) = fetch_verified_binary(&plan, trust)?;
    if let Some(current) = on_disk
        && already_current(current, &binary)
    {
        return Ok(UpdateDecision::AlreadyCurrent {
            latest: plan.latest,
        });
    }
    Ok(UpdateDecision::Available {
        plan,
        binary,
        digest,
    })
}

/// Download, verify against the trust root, extract, and atomically install at
/// `dest`. Returns the verified archive digest.
pub fn perform(
    plan: &UpdatePlan,
    trust: &crate::keyroles::RealmTrust,
    dest: &std::path::Path,
) -> Result<String, UpdateError> {
    let (binary, digest) = fetch_verified_binary(plan, trust)?;
    install_binary(&plan.latest, &binary, dest)?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    // rivet: verifies REQ-UPDATE-001
    #[test]
    fn version_comparison_is_strict_and_fails_closed() {
        assert!(is_newer("v0.8.0", "0.7.0"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("v0.7.0", "0.7.0"));
        assert!(!is_newer("0.6.9", "0.7.0"));
        // Unparseable never counts as newer.
        assert!(!is_newer("nightly", "0.7.0"));
        assert!(!is_newer("v0.8", "0.7.0"));
        assert!(!is_newer("0.8.0.1", "0.7.0"));
    }

    // rivet: verifies REQ-UPDATE-002
    #[test]
    fn a_wrong_version_string_does_not_force_an_update_when_the_bytes_match() {
        // The varve#38 loop: a binary reporting "0.13.1" that is actually the
        // latest release. Version strings alone say "update forever"; artifact
        // identity says "already current" and the loop terminates.
        let running = b"the-genuine-latest-binary";
        let latest = b"the-genuine-latest-binary";
        assert!(
            is_newer("v0.14.0", "0.13.1"),
            "version strings alone would loop"
        );
        assert!(
            already_current(running, latest),
            "identical verified bytes must read as already-current regardless of version"
        );
        // A genuine update has different bytes.
        assert!(!already_current(running, b"a-newer-binary"));
    }

    // rivet: verifies REQ-UPDATE-001
    #[test]
    fn the_binary_is_extracted_from_a_release_shaped_tarball() {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (name, bytes) in [("README.md", b"docs".as_slice()), ("varve", b"the-binary")] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, name, bytes).unwrap();
        }
        let targz = builder.into_inner().unwrap().finish().unwrap();
        assert_eq!(
            extract_tool_from_targz(&targz, "varve").unwrap(),
            b"the-binary"
        );
        let no_binary = {
            let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            let mut h = tar::Header::new_gnu();
            h.set_size(4);
            h.set_cksum();
            b.append_data(&mut h, "other", b"data".as_slice()).unwrap();
            b.into_inner().unwrap().finish().unwrap()
        };
        assert!(matches!(
            extract_tool_from_targz(&no_binary, "varve").unwrap_err(),
            UpdateError::NoBinaryInArchive
        ));
    }
}
