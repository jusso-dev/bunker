use crate::{crypto, file_lock::FileLock, policy::Policy};
use anyhow::{anyhow, bail, ensure, Context, Result};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const FORMAT_VERSION: u32 = 1;
const MAX_MANIFEST: u64 = 64 * 1024 * 1024;
/// walkdir 3 otherwise keeps every ancestor open, so a deep tree exhausts the 256
/// descriptors launchd allows and the snapshot omits whatever lies below. Beyond
/// this depth it reopens directories by path.
const MAX_OPEN_DIRECTORIES: usize = 64;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u32,
    salt: [u8; 16],
    wrapped_key: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_key: Option<bunker_keys::WrappedKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repository_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authentication: Option<String>,
}

#[path = "repository_keys.rs"]
mod keys;
pub use keys::KeySource;
#[path = "repository_maintenance.rs"]
mod maintenance;
pub use maintenance::{MaintenancePlan, MaintenanceReport};
#[path = "repository_setup.rs"]
mod setup;
pub use setup::{SetupScope, SetupSnapshot};
#[path = "repository_session.rs"]
mod session;
pub use session::{SessionRollback, SESSION_END, SESSION_ROLLBACK, SESSION_START};

#[path = "repository_git.rs"]
mod git;
pub use git::{GitArtifact, GitPart, RecoveryPlan};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub hash: String,
    pub chunks: Vec<String>,
    pub executable: bool,
    #[serde(default)]
    pub secret_references: Vec<bunker_discovery::SecretReference>,
    #[serde(default)]
    pub sanitized: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u32,
    pub id: String,
    pub created_at: u64,
    pub agent: Option<String>,
    pub session: Option<String>,
    pub trigger: String,
    pub region: Option<String>,
    pub files: Vec<FileEntry>,
    pub skipped: Vec<String>,
    #[serde(default)]
    pub diagnostics: Vec<FileDiagnostic>,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitArtifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<SetupScope>,
    /// Keyed hash of the canonical captured workspace path; absent on legacy and setup
    /// manifests. Binds session rollback to one workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// Capture time in nanoseconds, ordering captures within one second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_nanos: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiagnostic {
    pub path: String,
    pub reason: String,
    pub attempts: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub path: String,
    pub action: String,
    pub before: Option<String>,
    pub after: String,
    pub before_size: Option<u64>,
    pub after_size: u64,
    pub before_executable: Option<bool>,
    pub after_executable: bool,
    pub requires_rebind: bool,
    pub preview: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePlan {
    pub snapshot: String,
    pub destination: String,
    pub changes: Vec<Change>,
    pub confirmation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<bunker_git::RestorePlan>,
}

pub struct Repository {
    root: PathBuf,
    dir: Dir,
    key: Zeroizing<[u8; 32]>,
    header_digest: std::sync::RwLock<[u8; 32]>,
    _lock: FileLock,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub(crate) fn valid_id(id: &str) -> Result<()> {
    ensure!(
        id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "invalid object identifier"
    );
    Ok(())
}
fn size_cap_refusal(what: &str, size: u64, cap: u64) -> String {
    format!("{what} {size} bytes, over the {cap}-byte policy size cap (size_cap_bytes; sizeCapBytes on the control plane); no snapshot published")
}
pub fn safe_path(path: &str) -> Result<()> {
    bunker_discovery::validate_relative_path(Path::new(path))?;
    ensure!(
        !path.is_empty() && !path.contains('\\') && !path.contains(':') && !path.contains('\0'),
        "invalid relative path"
    );
    ensure!(
        Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_))),
        "path must be relative with no traversal"
    );
    ensure!(
        path.split('/')
            .all(|c| !c.is_empty() && !c.ends_with('.') && !c.ends_with(' ')),
        "non-portable path"
    );
    Ok(())
}
fn read_bounded(dir: &Dir, path: &str, maximum: u64) -> Result<Vec<u8>> {
    read_bounded_with_executable(dir, path, maximum).map(|(data, _)| data)
}
fn read_bounded_with_executable(dir: &Dir, path: &str, maximum: u64) -> Result<(Vec<u8>, bool)> {
    safe_path(path)?;
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = dir.open_with(path, &options)?;
    let before = file.metadata()?;
    ensure!(before.is_file(), "expected a regular file");
    ensure!(before.len() <= maximum, "file exceeds safety limit");
    let mut data = Vec::new();
    Read::take(&mut file, maximum + 1).read_to_end(&mut data)?;
    let after = file.metadata()?;
    ensure!(
        data.len() as u64 <= maximum,
        "file grew beyond safety limit"
    );
    ensure!(
        before.len() == after.len()
            && before.modified()? == after.modified()?
            && data.len() as u64 == after.len(),
        "file changed while being read; retry snapshot"
    );
    Ok((data, metadata_is_executable(&after)))
}
pub(crate) fn atomic_write(dir: &Dir, path: &str, bytes: &[u8], replace: bool) -> Result<()> {
    atomic_write_inner(dir, path, bytes, replace, true, false)
}
pub(crate) fn atomic_write_with_mode(
    dir: &Dir,
    path: &str,
    bytes: &[u8],
    replace: bool,
    executable: bool,
) -> Result<()> {
    atomic_write_inner(dir, path, bytes, replace, true, executable)
}
fn atomic_write_inner(
    dir: &Dir,
    path: &str,
    bytes: &[u8],
    replace: bool,
    sync_directory: bool,
    executable: bool,
) -> Result<()> {
    safe_path(path)?;
    if !replace && dir.try_exists(path)? {
        bail!("destination already exists");
    }
    let parent = Path::new(path).parent().unwrap_or(Path::new(""));
    if !parent.as_os_str().is_empty() {
        dir.create_dir_all(parent)?;
    }
    let temp = parent.join(format!(
        ".bunker-{}.tmp",
        hex::encode(crypto::random::<16>())
    ));
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    let mode = if executable { 0o700 } else { 0o600 };
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = executable;
    let result = (|| -> Result<()> {
        let mut file = dir.open_with(&temp, &options)?;
        #[cfg(unix)]
        {
            use cap_std::fs::PermissionsExt;
            file.set_permissions(cap_std::fs::Permissions::from_mode(mode))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        // Windows cannot rename or unlink this file while its handle is open.
        drop(file);
        if replace {
            dir.rename(&temp, dir, path)?;
        } else {
            rename_noreplace(dir, &temp, Path::new(path))?;
        }
        if sync_directory {
            sync_parents(dir, parent)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = dir.remove_file(&temp);
    }
    result
}

fn rename_noreplace(dir: &Dir, src: &Path, dst: &Path) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use cap_fs_ext::DirExt;
        use std::ffi::CString;
        use std::os::{fd::AsFd, fd::AsRawFd, unix::ffi::OsStrExt};

        let parent = dst.parent().unwrap_or(Path::new(""));
        let owned_parent;
        let parent_dir = if parent.as_os_str().is_empty() {
            dir
        } else {
            let mut current = dir.open_dir_nofollow(
                parent
                    .components()
                    .next()
                    .context("missing parent component")?,
            )?;
            for component in parent.components().skip(1) {
                current = current.open_dir_nofollow(component)?;
            }
            owned_parent = current;
            &owned_parent
        };
        let src_name = CString::new(src.file_name().context("missing temp filename")?.as_bytes())?;
        let dst_name = CString::new(
            dst.file_name()
                .context("missing destination filename")?
                .as_bytes(),
        )?;
        let pfd = parent_dir.as_fd().as_raw_fd();
        #[cfg(target_os = "linux")]
        let rc = unsafe {
            libc::renameat2(
                pfd,
                src_name.as_ptr(),
                pfd,
                dst_name.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        #[cfg(target_os = "macos")]
        let rc = unsafe {
            libc::renameatx_np(
                pfd,
                src_name.as_ptr(),
                pfd,
                dst_name.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
        ) {
            return Err(err.into());
        }
    }
    // Fallback for platforms/filesystems without atomic no-clobber rename.
    dir.hard_link(src, dir, dst)?;
    dir.remove_file(src)?;
    Ok(())
}

pub(crate) fn tx_aad_journal(id: &str) -> Vec<u8> {
    format!("bunker-tx-journal-v1:{id}").into_bytes()
}
pub(crate) fn tx_aad_git_journal(id: &str) -> Vec<u8> {
    format!("bunker-tx-git-journal-v1:{id}").into_bytes()
}
pub(crate) fn tx_aad_before(id: &str, index: usize) -> Vec<u8> {
    format!("bunker-tx-before-v1:{id}:{index}").into_bytes()
}
pub(crate) fn tx_aad_after(id: &str, index: usize) -> Vec<u8> {
    format!("bunker-tx-after-v1:{id}:{index}").into_bytes()
}

impl Repository {
    pub fn init(path: &Path, passphrase: &str) -> Result<Self> {
        Self::init_with_key_source(path, &KeySource::passphrase(passphrase))
    }
    pub fn open(path: &Path, passphrase: &str) -> Result<Self> {
        Self::open_with_key_source(path, &KeySource::passphrase(passphrase))
    }
    pub fn rewrap_passphrase(&self, new_passphrase: &str) -> Result<()> {
        self.rewrap_key(&KeySource::passphrase(new_passphrase))
    }
    /// Compatibility alias: this rewraps the existing data key, it does not rotate it.
    pub fn rotate_passphrase(&self, new_passphrase: &str) -> Result<()> {
        self.rewrap_passphrase(new_passphrase)
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn encrypted_object(&self, path: &str) -> Result<Vec<u8>> {
        if path == "repository.json" {
            let bytes = read_bounded(&self.dir, path, 8192)?;
            ensure!(
                *blake3::hash(&bytes).as_bytes()
                    == *self
                        .header_digest
                        .read()
                        .map_err(|_| anyhow!("header lock poisoned"))?,
                "repository header changed since unlock"
            );
            return Ok(bytes);
        }
        if let Some(id) = path.strip_prefix("chunks/") {
            valid_id(id)?;
            let bytes = read_bounded(&self.dir, path, 8 * 1024 * 1024 + 40)?;
            self.decode_chunk(id, &bytes)?;
            return Ok(bytes);
        }
        if let Some(id) = path.strip_prefix("snapshots/") {
            valid_id(id)?;
            let bytes = read_bounded(&self.dir, path, MAX_MANIFEST)?;
            self.decode_manifest(id, &bytes)?;
            return Ok(bytes);
        }
        bail!("only encrypted repository objects can be exported")
    }
    fn put_chunk(&self, bytes: &[u8]) -> Result<String> {
        let id = blake3::keyed_hash(&self.key, bytes).to_hex().to_string();
        let path = format!("chunks/{id}");
        if self.dir.try_exists(&path)? {
            ensure!(*self.chunk(&id)? == bytes, "existing chunk is corrupt");
        } else {
            atomic_write_inner(
                &self.dir,
                &path,
                &crypto::seal(&self.key, bytes, id.as_bytes())?,
                false,
                false,
                false,
            )?;
        }
        Ok(id)
    }
    fn chunk(&self, id: &str) -> Result<Zeroizing<Vec<u8>>> {
        valid_id(id)?;
        let encrypted = read_bounded(&self.dir, &format!("chunks/{id}"), 8 * 1024 * 1024 + 40)?;
        self.decode_chunk(id, &encrypted)
    }
    fn decode_chunk(&self, id: &str, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = crypto::open(&self.key, encrypted, id.as_bytes())?;
        ensure!(
            blake3::keyed_hash(&self.key, &bytes).to_hex().as_str() == id,
            "chunk digest mismatch"
        );
        Ok(bytes)
    }
    pub fn manifest(&self, id: &str) -> Result<Manifest> {
        valid_id(id)?;
        let bytes = read_bounded(&self.dir, &format!("snapshots/{id}"), MAX_MANIFEST)?;
        self.decode_manifest(id, &bytes)
    }
    fn decode_manifest(&self, id: &str, bytes: &[u8]) -> Result<Manifest> {
        let plain = crypto::open(&self.key, bytes, id.as_bytes())?;
        let manifest: Manifest = serde_json::from_slice(&plain)?;
        if let Some(scope) = &manifest.setup {
            scope.validate()?;
            ensure!(
                manifest.git.is_none(),
                "setup snapshots cannot include workspace Git state"
            );
        }
        ensure!(
            manifest.version == FORMAT_VERSION && manifest.id == id,
            "invalid snapshot manifest"
        );
        let mut paths = HashSet::new();
        let mut identities = bunker_discovery::PathIdentitySet::default();
        let mut total = 0u64;
        for file in &manifest.files {
            safe_path(&file.path)?;
            ensure!(
                paths.insert(file.path.clone()) && identities.insert(Path::new(&file.path)),
                "duplicate or case-colliding snapshot path"
            );
            ensure!(
                file.size <= 1024 * 1024 * 1024 && file.chunks.len() <= 262144,
                "manifest file exceeds safety limit"
            );
            valid_id(&file.hash)?;
            for chunk in &file.chunks {
                valid_id(chunk)?;
            }
            total = total
                .checked_add(file.size)
                .context("manifest size overflow")?;
        }
        ensure!(total == manifest.bytes, "manifest size mismatch");
        if let Some(git) = &manifest.git {
            git.validate()?;
        }
        Ok(manifest)
    }
    pub fn list(&self) -> Result<Vec<Manifest>> {
        let mut manifests = vec![];
        let mut inventory_bytes = 0u64;
        for entry in self.dir.read_dir("snapshots")? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("invalid snapshot name"))?;
            if name.starts_with('.') {
                continue;
            }
            ensure!(
                manifests.len() < 10000,
                "inventory exceeds 10000 snapshots; select a snapshot"
            );
            inventory_bytes = inventory_bytes
                .checked_add(entry.metadata()?.len())
                .context("inventory size overflow")?;
            ensure!(
                inventory_bytes <= MAX_MANIFEST,
                "inventory exceeds 64 MiB; select a snapshot"
            );
            manifests.push(self.manifest(&name)?);
        }
        manifests.sort_by_key(|m| (m.created_at, m.id.clone()));
        Ok(manifests)
    }
    /// Keyed identity of a canonical workspace path; never reveals the path itself.
    pub fn workspace_identity(&self, canonical: &Path) -> Result<String> {
        Ok(blake3::keyed_hash(
            &self.key,
            &serde_json::to_vec(&(
                "bunker-workspace-identity-v1",
                canonical.as_os_str().as_encoded_bytes(),
            ))?,
        )
        .to_hex()
        .to_string())
    }
    pub fn snapshot(
        &self,
        workspace: &Path,
        policy: &Policy,
        agent: Option<String>,
        session: Option<String>,
        trigger: &str,
    ) -> Result<Manifest> {
        self.snapshot_with_previous(workspace, policy, agent, session, trigger, None)
    }
    /// A caller-bound previous capture enables authenticated Git history comparison.
    /// Do not infer a workspace baseline from unrelated repository-wide snapshots.
    #[allow(clippy::too_many_arguments)]
    pub fn snapshot_with_previous(
        &self,
        workspace: &Path,
        policy: &Policy,
        agent: Option<String>,
        session: Option<String>,
        trigger: &str,
        previous: Option<&Manifest>,
    ) -> Result<Manifest> {
        policy.validate()?;
        let workspace = workspace.canonicalize()?;
        ensure!(
            !self.root.starts_with(&workspace) && !workspace.starts_with(&self.root),
            "repository and workspace must be disjoint"
        );
        let source = Dir::open_ambient_dir(&workspace, ambient_authority())?;
        let exclusions = bunker_discovery::ExclusionPolicy::new(&bunker_discovery::SafetyPolicy {
            extra_excludes: policy.exclusions.clone(),
            default_includes: policy.default_includes.clone(),
            ..Default::default()
        })?;
        let captured_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut manifest = Manifest {
            version: FORMAT_VERSION,
            id: hex::encode(crypto::random::<32>()),
            created_at: captured_at.as_secs(),
            agent,
            session,
            trigger: trigger.into(),
            region: policy.region.clone(),
            files: vec![],
            skipped: vec![],
            diagnostics: vec![],
            bytes: 0,
            git: None,
            setup: None,
            workspace: None,
            created_at_nanos: None,
        };
        // Only session rollback reads these fields. Older readers reject unknown
        // manifest fields, so other snapshots keep the earlier manifest shape.
        if manifest.trigger == SESSION_START || manifest.trigger == SESSION_END {
            manifest.workspace = Some(self.workspace_identity(&workspace)?);
            manifest.created_at_nanos =
                Some(u64::try_from(captured_at.as_nanos()).unwrap_or(u64::MAX));
        }
        // Hold cooperative exclusion through both Git and workspace capture.
        let _git_access = match git::ExclusiveAccess::optional(&workspace) {
            Ok(access) => {
                if access.is_some() {
                    let captured = match previous {
                        Some(previous) => {
                            self.capture_git_with_previous(&workspace, policy, Some(previous))
                        }
                        None => self.capture_git(&workspace, policy),
                    };
                    match captured {
                        Ok(artifact) => manifest.git = Some(artifact),
                        Err(_) => manifest.diagnostics.push(git::capture_diagnostic()),
                    }
                }
                access
            }
            Err(_) => {
                manifest.diagnostics.push(git::capture_diagnostic());
                None
            }
        };
        let mut candidates = vec![];
        let mut identities = bunker_discovery::PathIdentitySet::default();
        let mut total = 0u64;
        let mut walker = walkdir::WalkDir::new(&workspace)
            .follow_links(false)
            .max_open(MAX_OPEN_DIRECTORIES)
            .sort_by_file_name()
            .into_iter();
        let mut visited = 0usize;
        while let Some(entry) = walker.next() {
            visited += 1;
            ensure!(
                visited <= 100000,
                "snapshot exceeds 100000 visited entries; narrow workspace or policy"
            );
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    manifest.diagnostics.push(FileDiagnostic {
                        path: error
                            .path()
                            .and_then(|p| p.strip_prefix(&workspace).ok())
                            .map(|p| p.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/"))
                            .unwrap_or_default(),
                        reason: "directory_read_failed".into(),
                        attempts: 1,
                    });
                    continue;
                }
            };
            if entry.depth() == 0 {
                continue;
            }
            let relative_path = entry.path().strip_prefix(&workspace)?;
            let relative = relative_path
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            let reason = exclusions.reason(relative_path);
            let reason = match reason {
                Ok(reason) => reason,
                Err(_) => {
                    manifest.diagnostics.push(FileDiagnostic {
                        path: relative.clone(),
                        reason: "unsupported_path".into(),
                        attempts: 0,
                    });
                    if entry.file_type().is_dir() {
                        walker.skip_current_dir();
                    }
                    continue;
                }
            };
            if let Some(reason) = reason {
                // An include may target a descendant of a default-excluded directory.
                if entry.file_type().is_dir()
                    && !policy.default_includes.is_empty()
                    && exclusions.is_overridable_artifact(relative_path, &reason)
                {
                    continue;
                }
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                manifest.skipped.push(relative.clone());
                let reason = match reason {
                    bunker_discovery::ExclusionReason::Policy => "policy_exclusion".to_owned(),
                    bunker_discovery::ExclusionReason::Credentials => "credential_path".to_owned(),
                    bunker_discovery::ExclusionReason::Environment => "environment_file".to_owned(),
                    bunker_discovery::ExclusionReason::Transcript => {
                        "agent_private_data".to_owned()
                    }
                    other => format!("excluded_{other:?}").to_ascii_lowercase(),
                };
                manifest.diagnostics.push(FileDiagnostic {
                    path: relative,
                    reason,
                    attempts: 0,
                });
                continue;
            }
            if !entry.file_type().is_file() {
                if !entry.file_type().is_dir() {
                    manifest.skipped.push(relative.clone());
                    manifest.diagnostics.push(FileDiagnostic {
                        path: relative,
                        reason: "not_regular_file".into(),
                        attempts: 0,
                    });
                }
                continue;
            }
            if relative_path.to_str().is_none() || safe_path(&relative).is_err() {
                manifest.skipped.push(relative.clone());
                manifest.diagnostics.push(FileDiagnostic {
                    path: relative,
                    reason: "unsupported_path".into(),
                    attempts: 0,
                });
                continue;
            }
            if !identities.insert(relative_path) {
                manifest.skipped.push(relative.clone());
                manifest.diagnostics.push(FileDiagnostic {
                    path: relative,
                    reason: "case_collision".into(),
                    attempts: 0,
                });
                continue;
            }
            let size = match entry.metadata() {
                Ok(meta) => meta.len(),
                Err(_) => {
                    manifest.skipped.push(relative.clone());
                    manifest.diagnostics.push(FileDiagnostic {
                        path: relative,
                        reason: "metadata_failed".into(),
                        attempts: 1,
                    });
                    continue;
                }
            };
            let cap = if agent_config(&relative) {
                policy.max_file_bytes.min(MAX_CONFIG)
            } else {
                policy.max_file_bytes
            };
            if size > cap {
                manifest.skipped.push(relative.clone());
                manifest.diagnostics.push(FileDiagnostic {
                    path: relative,
                    reason: "file_size_cap".into(),
                    attempts: 0,
                });
                continue;
            }
            total = total.checked_add(size).context("workspace size overflow")?;
            // Keep measuring so the refusal reports the actual workspace size.
            if total > policy.size_cap_bytes {
                continue;
            }
            ensure!(
                candidates.len() < 100000,
                "snapshot exceeds 100000 files; narrow workspace or policy"
            );
            candidates.push(relative);
        }
        ensure!(
            total <= policy.size_cap_bytes,
            size_cap_refusal("workspace is", total, policy.size_cap_bytes)
        );
        for relative in candidates {
            let mut captured = None;
            for attempt in 1..=3 {
                let result = (|| -> Result<_> {
                    reject_symlinks(&source, &relative).context("unsafe_source_path")?;
                    let cap = if agent_config(&relative) {
                        policy.max_file_bytes.min(MAX_CONFIG)
                    } else {
                        policy.max_file_bytes
                    };
                    let (raw, executable) = read_bounded_with_executable(&source, &relative, cap)
                        .context("source_read_failed")?;
                    let content = sanitize(&relative, Zeroizing::new(raw))
                        .map_err(|error| anyhow!("configuration_sanitization_failed: {error}"))?;
                    Ok((content, executable))
                })();
                match result {
                    Ok(value) => {
                        if attempt > 1 {
                            manifest.diagnostics.push(FileDiagnostic {
                                path: relative.clone(),
                                reason: "read_retry_succeeded".into(),
                                attempts: attempt,
                            });
                        }
                        captured = Some(value);
                        break;
                    }
                    Err(_) if attempt < 3 => {
                        std::thread::sleep(std::time::Duration::from_millis(10))
                    }
                    Err(error) => {
                        manifest.skipped.push(relative.clone());
                        manifest.diagnostics.push(FileDiagnostic {
                            path: relative.clone(),
                            reason: error.to_string(),
                            attempts: attempt,
                        });
                    }
                }
            }
            let Some((content, executable)) = captured else {
                continue;
            };
            let bytes = Zeroizing::new(content.bytes);
            manifest.bytes = manifest
                .bytes
                .checked_add(bytes.len() as u64)
                .context("size overflow")?;
            ensure!(
                manifest.bytes <= policy.size_cap_bytes,
                size_cap_refusal(
                    "sanitized workspace content is at least",
                    manifest.bytes,
                    policy.size_cap_bytes
                )
            );
            let mut chunks = vec![];
            for chunk in fastcdc::v2020::FastCDC::new(&bytes, 64 * 1024, 256 * 1024, 1024 * 1024) {
                chunks.push(self.put_chunk(&bytes[chunk.offset..chunk.offset + chunk.length])?);
            }
            manifest.files.push(FileEntry {
                path: relative,
                size: bytes.len() as u64,
                hash: blake3::hash(&bytes).to_hex().to_string(),
                chunks,
                executable,
                sanitized: content.modified,
                secret_references: content.secret_references,
            });
        }
        if manifest.git.as_ref().is_some_and(|git| {
            manifest
                .bytes
                .saturating_add(git.metadata.size)
                .saturating_add(git.pack.size)
                > policy.size_cap_bytes
        }) {
            manifest.git = None;
            manifest.diagnostics.push(FileDiagnostic {
                path: ".git".into(),
                reason: "git_capture_size_cap".into(),
                attempts: 1,
            });
        }
        // Each new chunk has synced file data; publish the directory once before
        // any manifest can reference those chunks.
        sync_dir(&self.dir, Path::new("chunks"))?;
        let plaintext = Zeroizing::new(serde_json::to_vec(&manifest)?);
        ensure!(
            plaintext.len() as u64 + 40 <= MAX_MANIFEST,
            "snapshot has too many files"
        );
        atomic_write(
            &self.dir,
            &format!("snapshots/{}", manifest.id),
            &crypto::seal(&self.key, &plaintext, manifest.id.as_bytes())?,
            false,
        )?;
        Ok(manifest)
    }
    /// Safety snapshot of the destination before a restore overwrites existing files or Git
    /// state, so the restore itself can be undone. `None` when nothing existing changes.
    pub fn pre_restore_snapshot(
        &self,
        plan: &RestorePlan,
        policy: &Policy,
    ) -> Result<Option<Manifest>> {
        let git_changes = plan.git.as_ref().is_some_and(|git| {
            git.prior_index_fingerprint.as_ref() != Some(&git.desired_index_fingerprint)
                || git.desired_refs.iter().any(|(name, oid)| {
                    git.prior_refs.get(name).and_then(Option::as_ref) != Some(oid)
                })
                || !git.stash_oldest_first.is_empty()
        });
        if !git_changes && !plan.changes.iter().any(|c| c.action == "overwrite") {
            return Ok(None);
        }
        let manifest = self.snapshot(
            Path::new(&plan.destination),
            policy,
            None,
            None,
            "pre-restore",
        )?;
        ensure!(
            !git_changes || manifest.git.is_some(),
            "pre-restore snapshot could not capture current Git state; restore not started"
        );
        ensure!(
            plan.changes.iter().filter(|c| c.action == "overwrite").all(|change| {
                manifest.files.iter().any(|file| file.path == change.path)
            }),
            "pre-restore snapshot omitted a file to overwrite; check snapshot policy and diagnostics; restore not started"
        );
        self.audit(
            "pre_restore_snapshot",
            serde_json::json!({"snapshot":manifest.id,"restoring":plan.snapshot}),
        )?;
        Ok(Some(manifest))
    }
    pub fn file_bytes(&self, file: &FileEntry) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::new());
        for id in &file.chunks {
            let chunk = self.chunk(id)?;
            ensure!(
                bytes.len() as u64 + chunk.len() as u64 <= file.size,
                "file size mismatch"
            );
            bytes.extend_from_slice(&chunk);
        }
        ensure!(
            bytes.len() as u64 == file.size && blake3::hash(&bytes).to_hex().as_str() == file.hash,
            "file integrity check failed"
        );
        Ok(bytes)
    }
    pub fn verify_file(&self, file: &FileEntry) -> Result<()> {
        let mut hasher = blake3::Hasher::new();
        let mut total = 0u64;
        for id in &file.chunks {
            let chunk = self.chunk(id)?;
            total = total
                .checked_add(chunk.len() as u64)
                .context("file size overflow")?;
            ensure!(total <= file.size, "file size mismatch");
            hasher.update(&chunk);
        }
        ensure!(
            total == file.size && hasher.finalize().to_hex().as_str() == file.hash,
            "file integrity check failed"
        );
        Ok(())
    }
    pub fn verify(&self, id: &str) -> Result<Manifest> {
        let manifest = self.manifest(id)?;
        for file in &manifest.files {
            self.verify_file(file)?;
        }
        if let Some(git) = &manifest.git {
            self.git_capture(git)?;
        }
        Ok(manifest)
    }
    pub fn plan(
        &self,
        id: &str,
        destination: &Path,
        selection: Option<&str>,
    ) -> Result<RestorePlan> {
        let _access = if selection.is_none() && self.manifest(id)?.git.is_some() {
            Some(git::ExclusiveAccess::required(
                &destination.canonicalize()?,
            )?)
        } else {
            None
        };
        self.plan_locked(id, destination, selection)
    }
    fn plan_locked(
        &self,
        id: &str,
        destination: &Path,
        selection: Option<&str>,
    ) -> Result<RestorePlan> {
        let manifest = self.manifest(id)?;
        let destination = destination
            .canonicalize()
            .context("restore destination must exist")?;
        ensure!(
            !destination.starts_with(&self.root) && !self.root.starts_with(&destination),
            "cannot restore into or around the repository"
        );
        ensure!(
            manifest.trigger != SESSION_ROLLBACK
                || manifest.workspace.is_some()
                    && manifest.workspace == Some(self.workspace_identity(&destination)?),
            "session rollback belongs to another workspace; restore it only into the workspace its session captured"
        );
        let dir = Dir::open_ambient_dir(&destination, ambient_authority())?;
        let mut changes = vec![];
        let mut preview_bytes = 0usize;
        let mut found = selection.is_none();
        for file in &manifest.files {
            if selection.is_some_and(|s| s != file.path) {
                continue;
            }
            found = true;
            reject_symlinks(&dir, &file.path)?;
            let before_state = destination_state(&dir, &file.path)?;
            let before = before_state.as_ref().map(|s| s.0.clone());
            let unchanged = before_state
                .as_ref()
                .is_some_and(|s| s.0 == file.hash && s.2 == file.executable);
            let requires_rebind = file.sanitized
                || file
                    .secret_references
                    .iter()
                    .any(|r| r.kind == bunker_discovery::ReferenceKind::RebindRequired)
                || (file.secret_references.is_empty()
                    && agent_config(&file.path)
                    && (file.size > MAX_CONFIG
                        || self
                            .file_bytes(file)?
                            .windows(b"BUNKER_SECRET_".len())
                            .any(|w| w == b"BUNKER_SECRET_")));
            // Legacy manifests did not persist references. Their generated
            // placeholders still require explicit rebind-overwrite consent.
            let preview = if unchanged {
                "No content or executable-mode changes.".into()
            } else {
                self.preview(&dir, file, before_state.is_some())?
            };
            preview_bytes += preview.len();
            ensure!(
                preview_bytes <= 4 * 1024 * 1024,
                "preview exceeds 4 MiB; select a file"
            );
            ensure!(
                changes.len() < 10000,
                "preview exceeds 10000 files; select a file"
            );
            changes.push(Change {
                path: file.path.clone(),
                action: if unchanged {
                    "unchanged"
                } else if before.is_some() {
                    "overwrite"
                } else {
                    "create"
                }
                .into(),
                before_size: before_state.as_ref().map(|s| s.1),
                before_executable: before_state.as_ref().map(|s| s.2),
                after_size: file.size,
                after_executable: file.executable,
                requires_rebind,
                preview,
                before,
                after: file.hash.clone(),
            });
        }
        ensure!(found, "selected file is not in snapshot");
        let mut plan = RestorePlan {
            snapshot: id.into(),
            destination: destination.to_string_lossy().into_owned(),
            changes,
            confirmation: String::new(),
            git: if selection.is_none() {
                manifest
                    .git
                    .as_ref()
                    .map(|artifact| {
                        bunker_git::GitBackup::default()
                            .plan_restore(&destination, &self.git_capture(artifact)?)
                    })
                    .transpose()?
            } else {
                None
            },
        };
        plan.confirmation = blake3::hash(&serde_json::to_vec(&plan)?)
            .to_hex()
            .to_string();
        Ok(plan)
    }
    fn preview(&self, dir: &Dir, file: &FileEntry, exists: bool) -> Result<String> {
        const LIMIT: u64 = 16 * 1024;
        if file.size > LIMIT || (exists && dir.metadata(&file.path)?.len() > LIMIT) {
            return Ok(
                "Content preview omitted (larger than 16 KiB); see size and executable mode."
                    .into(),
            );
        }
        let before = if exists {
            Zeroizing::new(read_bounded(dir, &file.path, LIMIT)?)
        } else {
            Zeroizing::new(vec![])
        };
        let after = self.file_bytes(file)?;
        let redact = |bytes: &[u8]| -> String {
            match bunker_discovery::sanitize(bytes, bunker_discovery::FileFormat::Text) {
                Ok(content) => String::from_utf8_lossy(&content.bytes).into_owned(),
                Err(_) => "[binary or sensitive content omitted]".into(),
            }
        };
        // Complete small-file views are deliberately simple, bounded, and redacted.
        let mut preview = String::from("--- current (redacted)\n+++ snapshot (redacted)\n");
        for line in redact(&before).lines() {
            preview.push_str(&format!("- {line}\n"));
        }
        for line in redact(&after).lines() {
            preview.push_str(&format!("+ {line}\n"));
        }
        Ok(preview)
    }
    pub fn restore(
        &self,
        id: &str,
        destination: &Path,
        selection: Option<&str>,
        confirmation: &str,
    ) -> Result<RestorePlan> {
        self.restore_with_options(id, destination, selection, confirmation, false)
    }
    /// Local operator action, NOT independent human authentication. An agent with
    /// the same OS identity can call this too; MCP requests never route here.
    pub fn restore_with_options(
        &self,
        id: &str,
        destination: &Path,
        selection: Option<&str>,
        confirmation: &str,
        allow_rebind_overwrite: bool,
    ) -> Result<RestorePlan> {
        self.restore_with_authorization(
            id,
            destination,
            selection,
            confirmation,
            allow_rebind_overwrite,
            || Ok(()),
        )
    }
    /// Revalidate independent authorization after staging and at mutation boundaries.
    /// An authorization failure retains the encrypted transaction for recovery.
    pub fn restore_with_authorization(
        &self,
        id: &str,
        destination: &Path,
        selection: Option<&str>,
        confirmation: &str,
        allow_rebind_overwrite: bool,
        mut authorize: impl FnMut() -> Result<()>,
    ) -> Result<RestorePlan> {
        authorize()?;
        let _access = if selection.is_none() && self.manifest(id)?.git.is_some() {
            Some(git::ExclusiveAccess::required(
                &destination.canonicalize()?,
            )?)
        } else {
            None
        };
        let plan = self.plan_locked(id, destination, selection)?;
        ensure!(
            confirmation == plan.confirmation,
            "restore confirmation missing or stale; review fresh diff"
        );
        ensure!(allow_rebind_overwrite || !plan.changes.iter().any(|c| c.requires_rebind && c.before.is_some() && c.action != "unchanged"),
            "sanitized configuration would overwrite existing settings with unbound secret placeholders; explicitly opt in with --allow-rebind-overwrite");
        let manifest = self.manifest(id)?;
        for file in &manifest.files {
            if selection.is_none_or(|selected| selected == file.path) {
                self.file_bytes(file)?;
            }
        }
        if let Some(artifact) = manifest.git.as_ref().filter(|_| selection.is_none()) {
            self.git_capture(artifact)?;
        }
        let dir = Dir::open_ambient_dir(&plan.destination, ambient_authority())?;
        let entries: BTreeMap<_, _> = manifest
            .files
            .iter()
            .map(|f| (f.path.as_str(), f))
            .collect();
        ensure!(
            plan.changes.len() <= 10000,
            "restore exceeds 10000-file transaction limit; select a file"
        );
        let transaction = hex::encode(crypto::random::<32>());
        let base = format!("transactions/{transaction}");
        let journal_aad = tx_aad_journal(&transaction);
        let mut journal = serde_json::json!({"id":transaction,"plan":plan,"status":"staging","applied":[],"preimages":[]});
        let save_journal = |value: &serde_json::Value| -> Result<()> {
            atomic_write(
                &self.dir,
                &format!("{base}/journal"),
                &crypto::seal(&self.key, &serde_json::to_vec(value)?, &journal_aad)?,
                true,
            )
        };
        save_journal(&journal)?;
        let result = (|| -> Result<()> {
            let mut staged_bytes = 0u64;
            for (index, change) in plan.changes.iter().enumerate() {
                if change.action == "unchanged" {
                    continue;
                }
                reject_symlinks(&dir, &change.path)?;
                let current = destination_state(&dir, &change.path)?;
                ensure!(
                    current.as_ref().map(|s| &s.0) == change.before.as_ref()
                        && current.as_ref().map(|s| s.2) == change.before_executable,
                    "destination changed since preview"
                );
                staged_bytes = staged_bytes
                    .checked_add(change.before_size.unwrap_or(0))
                    .and_then(|n| n.checked_add(change.after_size))
                    .context("restore size overflow")?;
                ensure!(
                    staged_bytes <= 2 * 1024 * 1024 * 1024,
                    "restore staging exceeds 2 GiB; select a file"
                );
                if change.before.is_some() {
                    let original =
                        Zeroizing::new(read_bounded(&dir, &change.path, 1024 * 1024 * 1024)?);
                    ensure!(
                        Some(blake3::hash(&original).to_hex().to_string()) == change.before,
                        "destination changed while staging"
                    );
                    atomic_write(
                        &self.dir,
                        &format!("{base}/{index}.before"),
                        &crypto::seal(&self.key, &original, &tx_aad_before(&transaction, index))?,
                        false,
                    )?;
                }
                let bytes = self.file_bytes(entries[change.path.as_str()])?;
                atomic_write(
                    &self.dir,
                    &format!("{base}/{index}.after"),
                    &crypto::seal(&self.key, &bytes, &tx_aad_after(&transaction, index))?,
                    false,
                )?;
                journal["preimages"].as_array_mut().unwrap().push(serde_json::json!({"index":index,"path":change.path,"existed":change.before.is_some(),"executable":change.before_executable}));
            }
            // Persist all staged preimage metadata before auditing and mutation.
            save_journal(&journal)?;
            // Audit and persist intent before changing any destination file.
            self.audit(
                "restore_started",
                serde_json::json!({"transaction":transaction,"snapshot":id}),
            )?;
            journal["status"] = serde_json::json!("applying");
            save_journal(&journal)?;
            authorize()?;
            if let Some(git_plan) = &plan.git {
                let capture =
                    self.git_capture(manifest.git.as_ref().context("missing Git artifact")?)?;
                bunker_git::GitBackup::default().apply_restore_with_authorization(
                    git_plan,
                    &capture,
                    |git_journal| {
                        self.save_git_journal(&transaction, git_journal)?;
                        journal["git_started"] = serde_json::json!(true);
                        save_journal(&journal)
                    },
                    &mut authorize,
                )?;
                journal["git_applied"] = serde_json::json!(true);
                save_journal(&journal)?;
            }
            for (index, change) in plan.changes.iter().enumerate() {
                if change.action == "unchanged" {
                    continue;
                }
                reject_symlinks(&dir, &change.path)?;
                let current = destination_state(&dir, &change.path)?;
                ensure!(
                    current.as_ref().map(|s| &s.0) == change.before.as_ref()
                        && current.as_ref().map(|s| s.2) == change.before_executable,
                    "destination changed before write"
                );
                journal["in_flight"] = serde_json::json!(index);
                save_journal(&journal)?;
                let encrypted = read_bounded(
                    &self.dir,
                    &format!("{base}/{index}.after"),
                    1024 * 1024 * 1024 + 40,
                )?;
                let bytes =
                    crypto::open(&self.key, &encrypted, &tx_aad_after(&transaction, index))?;
                ensure!(
                    bytes.len() as u64 == change.after_size
                        && blake3::hash(&bytes).to_hex().as_str() == change.after,
                    "staged restore payload integrity check failed"
                );
                authorize()?;
                atomic_write_with_mode(
                    &dir,
                    &change.path,
                    &bytes,
                    change.before.is_some(),
                    change.after_executable,
                )?;
                journal["applied"]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!(index));
                journal["in_flight"] = serde_json::Value::Null;
                save_journal(&journal)?;
            }
            journal["status"] = serde_json::json!("completed");
            save_journal(&journal)?;
            for (index, change) in plan.changes.iter().enumerate() {
                if change.action != "unchanged" {
                    self.dir.remove_file(format!("{base}/{index}.after"))?;
                }
            }
            sync_parents(&self.dir, Path::new(&base))?;
            self.audit(
                "restore_completed",
                serde_json::json!({"transaction":transaction,"snapshot":id}),
            )?;
            Ok(())
        })();
        if let Err(error) = result {
            // Never erase evidence: a crash or failed write leaves encrypted
            // preimages, staged files and durable in-flight/progress metadata.
            let outcome = if journal["status"] == "completed" {
                "completed_audit_failed"
            } else {
                "interrupted"
            };
            journal["status"] = serde_json::json!(outcome);
            let _ = save_journal(&journal);
            return Err(error.context(format!("restore {outcome}; inspect encrypted transaction {transaction}; preimages retained")));
        }
        Ok(plan)
    }
    pub(crate) fn open_tx_object(
        &self,
        aad: &[u8],
        legacy_id: Option<&str>,
        encrypted: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        match crypto::open(&self.key, encrypted, aad) {
            Ok(plain) => Ok(plain),
            Err(err) => {
                if let Some(id) = legacy_id {
                    crypto::open(&self.key, encrypted, id.as_bytes())
                } else {
                    Err(err)
                }
            }
        }
    }
    pub fn restore_journal(&self, id: &str) -> Result<serde_json::Value> {
        valid_id(id)?;
        let bytes = read_bounded(
            &self.dir,
            &format!("transactions/{id}/journal"),
            MAX_MANIFEST,
        )?;
        Ok(serde_json::from_slice(&self.open_tx_object(
            &tx_aad_journal(id),
            Some(id),
            &bytes,
        )?)?)
    }
    pub fn audit(&self, event: &str, detail: serde_json::Value) -> Result<()> {
        let id = hex::encode(crypto::random::<32>());
        let bytes =
            serde_json::to_vec(&serde_json::json!({"at":now(),"event":event,"detail":detail}))?;
        atomic_write(
            &self.dir,
            &format!("audit/{id}"),
            &crypto::seal(&self.key, &bytes, id.as_bytes())?,
            false,
        )
    }
    #[cfg(test)]
    pub(crate) fn audit_details(&self, event: &str) -> Result<Vec<serde_json::Value>> {
        let mut details = vec![];
        for entry in self.dir.read_dir("audit")? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            let bytes = read_bounded(&self.dir, &format!("audit/{name}"), MAX_MANIFEST)?;
            let value: serde_json::Value =
                serde_json::from_slice(&crypto::open(&self.key, &bytes, name.as_bytes())?)?;
            if value["event"] == event {
                details.push(value["detail"].clone());
            }
        }
        Ok(details)
    }
    pub fn save_request(&self, value: &serde_json::Value) -> Result<String> {
        ensure!(
            self.dir.read_dir("requests")?.take(1024).count() < 1024,
            "request quota reached (1024); operator maintenance required"
        );
        let bytes = Zeroizing::new(serde_json::to_vec(value)?);
        ensure!(
            bytes.len() <= 1024 * 1024,
            "request exceeds 1 MiB; select a file"
        );
        let id = hex::encode(crypto::random::<32>());
        atomic_write(
            &self.dir,
            &format!("requests/{id}"),
            &crypto::seal(&self.key, &bytes, id.as_bytes())?,
            false,
        )?;
        self.audit(
            "restore_requested",
            serde_json::json!({"request":id,"execution":"disabled_pending_independent_human_auth"}),
        )?;
        Ok(id)
    }
    pub fn request(&self, id: &str) -> Result<serde_json::Value> {
        valid_id(id)?;
        let encrypted = read_bounded(&self.dir, &format!("requests/{id}"), 1024 * 1024 + 40)?;
        Ok(serde_json::from_slice(&crypto::open(
            &self.key,
            &encrypted,
            id.as_bytes(),
        )?)?)
    }
    /// Operator-only maintenance, deliberately absent from MCP. Removes only
    /// authenticated decided or expired records; active pending requests survive.
    /// A bounded batch and audit-before-delete keep retries safe and reviewable.
    pub fn prune_requests(&self, limit: usize) -> Result<usize> {
        ensure!((1..=1024).contains(&limit), "prune limit must be 1..1024");
        let mut selected = vec![];
        for entry in self.dir.read_dir("requests")?.take(1024) {
            let entry = entry?;
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if valid_id(&id).is_err() || !entry.file_type()?.is_file() {
                continue;
            }
            let request = match self.request(&id) {
                Ok(request) => request,
                Err(_) => continue,
            };
            let decided = matches!(
                request["status"].as_str(),
                Some("denied" | "expired" | "approved")
            );
            let expired_local = request["status"] == "pending"
                && request["expires_at"]
                    .as_u64()
                    .is_some_and(|expiry| expiry <= now());
            let expired_host = (request.get("frozen").is_some()
                || request.get("bridge_intent").is_some())
                && request["expires_at"]
                    .as_str()
                    .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                    .is_some_and(|expiry| expiry.timestamp() <= now() as i64);
            if decided || expired_local || expired_host {
                selected.push(id);
                if selected.len() == limit {
                    break;
                }
            }
        }
        if selected.is_empty() {
            return Ok(0);
        }
        self.audit(
            "restore_requests_prune",
            serde_json::json!({"requests": selected}),
        )?;
        for id in &selected {
            self.dir.remove_file(format!("requests/{id}"))?;
        }
        sync_parents(&self.dir, Path::new("requests"))?;
        Ok(selected.len())
    }
    pub fn decide_request(
        &self,
        id: &str,
        approve: bool,
        confirmation: Option<&str>,
    ) -> Result<serde_json::Value> {
        let mut request = self.request(id)?;
        ensure!(
            request["status"] == "pending",
            "request has already been decided"
        );
        let expired = request["expires_at"]
            .as_u64()
            .context("invalid request expiry")?
            <= now();
        let status = if expired {
            "expired"
        } else if approve {
            "approved"
        } else {
            "denied"
        };
        if approve && !expired {
            let _ = confirmation;
            bail!("request execution disabled: independent human authorization is not implemented; the repository passphrase, confirmation digest and TTY are not independent authority");
        }
        request["status"] = serde_json::json!(status);
        atomic_write(
            &self.dir,
            &format!("requests/{id}"),
            &crypto::seal(&self.key, &serde_json::to_vec(&request)?, id.as_bytes())?,
            true,
        )?;
        self.audit(
            "restore_request_decided",
            serde_json::json!({"request":id,"status":request["status"]}),
        )?;
        if expired {
            bail!("request expired; request a fresh preview");
        }
        Ok(request)
    }
}

fn reject_symlinks(dir: &Dir, path: &str) -> Result<()> {
    safe_path(path)?;
    let mut current = PathBuf::new();
    for component in Path::new(path).components() {
        current.push(component);
        match dir.symlink_metadata(&current) {
            Ok(meta) => ensure!(
                !meta.is_symlink(),
                "symlinks are not allowed in restore/source paths"
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

const MAX_CONFIG: u64 = 1024 * 1024;

/// Only known structured agent setup targets are sanitized. Ordinary workspace
/// documents and code (including binaries) are always preserved byte-for-byte.
pub fn agent_config(path: &str) -> bool {
    bunker_discovery::agent_config(Path::new(path))
}
pub fn default_excluded(path: &Path) -> bool {
    bunker_discovery::ExclusionPolicy::new(&bunker_discovery::SafetyPolicy::default())
        .and_then(|p| p.reason(path))
        .map_or(true, |r| r.is_some())
}
fn sanitize(
    path: &str,
    mut input: Zeroizing<Vec<u8>>,
) -> Result<bunker_discovery::SanitizedContent> {
    if agent_config(path) {
        ensure!(
            input.len() as u64 <= MAX_CONFIG,
            "configuration exceeds sanitizer cap"
        );
        bunker_discovery::sanitize(
            &input,
            bunker_discovery::FileFormat::for_path(Path::new(path)),
        )
    } else {
        Ok(bunker_discovery::SanitizedContent {
            bytes: std::mem::take(&mut *input),
            modified: false,
            secret_references: vec![],
        })
    }
}
fn metadata_is_executable(meta: &cap_std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use cap_std::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}
fn sync_parents(dir: &Dir, parent: &Path) -> Result<()> {
    let mut current = parent.to_path_buf();
    loop {
        let target = if current.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &current
        };
        sync_dir(dir, target)?;
        if !current.pop() {
            break;
        }
    }
    Ok(())
}
/// Persist directory entries. `Dir::open_dir` uses `O_PATH` on Linux, which
/// cannot be fsynced (EBADF), so reopen readable. `O_DIRECTORY | O_NONBLOCK`
/// refuse (without blocking on) a FIFO or other non-directory planted at the
/// path. Windows has no directory fsync; NTFS journals the metadata and
/// directory handles reject flushes.
pub(crate) fn sync_dir(dir: &Dir, path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use cap_fs_ext::OpenOptionsMaybeDirExt;
        use cap_std::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .maybe_dir(true)
            .follow(FollowSymlinks::No)
            .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK);
        let file = dir.open_with(path, &options)?;
        ensure!(file.metadata()?.is_dir(), "expected a directory");
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = (dir, path);
    Ok(())
}
/// Like [`sync_dir`] for a directory addressed by an ambient path.
pub fn sync_ambient_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK)
            .open(path)?;
        ensure!(file.metadata()?.is_dir(), "expected a directory");
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
pub(crate) fn durable_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing parent")?;
    let dir = Dir::open_ambient_dir(parent, ambient_authority())?;
    atomic_write(
        &dir,
        path.file_name()
            .and_then(|p| p.to_str())
            .context("invalid name")?,
        bytes,
        true,
    )
}

/// Hash destination content with constant memory, checking for concurrent changes.
fn destination_state(dir: &Dir, path: &str) -> Result<Option<(String, u64, bool)>> {
    if !dir.try_exists(path)? {
        return Ok(None);
    }
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = dir.open_with(path, &options)?;
    let before = file.metadata()?;
    ensure!(
        before.is_file() && before.len() <= 1024 * 1024 * 1024,
        "destination is not a regular file within 1 GiB cap"
    );
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0; 64 * 1024];
    let mut count = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        ensure!(count <= 1024 * 1024 * 1024, "destination exceeds size cap");
        hasher.update(&buffer[..n]);
    }
    let after = file.metadata()?;
    ensure!(
        count == before.len()
            && before.len() == after.len()
            && before.modified()? == after.modified()?,
        "destination changed while hashing"
    );
    Ok(Some((
        hasher.finalize().to_hex().to_string(),
        count,
        metadata_is_executable(&after),
    )))
}

#[cfg(test)]
mod review_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn directory_sync_refuses_a_planted_fifo_without_blocking() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let fifo =
            std::ffi::CString::new(root.join("fifo").as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (sender, receiver) = std::sync::mpsc::channel();
        let path = root.clone();
        std::thread::spawn(move || {
            let dir = Dir::open_ambient_dir(&path, ambient_authority()).unwrap();
            let _ = sender.send((
                sync_dir(&dir, Path::new("fifo")).is_err(),
                sync_ambient_dir(&path.join("fifo")).is_err(),
                sync_dir(&dir, Path::new(".")).is_ok() && sync_ambient_dir(&path).is_ok(),
            ));
        });
        let (relative, ambient, directory) = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("directory sync blocked opening a FIFO");
        assert!(relative && ambient, "FIFO accepted as a directory");
        assert!(directory, "real directory no longer syncs");
    }
    #[test]
    fn legacy_manifest_without_reference_metadata_still_requires_rebind_opt_in() {
        let root = tempfile::tempdir().unwrap();
        let work = root.path().join("work");
        fs::create_dir(&work).unwrap();
        fs::write(
            work.join(".mcp.json"),
            br#"{"env":{"API_KEY":"fixture-literal"}}"#,
        )
        .unwrap();
        let repo = Repository::init(&root.path().join("repo"), "fixture-passphrase-only").unwrap();
        let manifest = repo
            .snapshot(&work, &Policy::default(), None, None, "test")
            .unwrap();
        let mut legacy = serde_json::to_value(&manifest).unwrap();
        for file in legacy["files"].as_array_mut().unwrap() {
            file.as_object_mut().unwrap().remove("secret_references");
            file.as_object_mut().unwrap().remove("sanitized");
        }
        atomic_write(
            &repo.dir,
            &format!("snapshots/{}", manifest.id),
            &crypto::seal(
                &repo.key,
                &serde_json::to_vec(&legacy).unwrap(),
                manifest.id.as_bytes(),
            )
            .unwrap(),
            true,
        )
        .unwrap();
        let plan = repo.plan(&manifest.id, &work, None).unwrap();
        assert!(plan.changes[0].requires_rebind);
        assert!(repo
            .restore(&manifest.id, &work, None, &plan.confirmation)
            .is_err());
        assert!(fs::read_to_string(work.join(".mcp.json"))
            .unwrap()
            .contains("fixture-literal"));
    }

    #[cfg(unix)]
    #[test]
    fn restore_publishes_executable_mode_atomically_without_post_write_authorization_gap() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let work = root.path().join("work");
        fs::create_dir(&work).unwrap();
        let script = work.join("run.sh");
        fs::write(&script, b"#!/bin/sh\necho v1\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let repo = Repository::init(&root.path().join("repo"), "fixture-passphrase-only").unwrap();
        let manifest = repo
            .snapshot(&work, &Policy::default(), None, None, "test")
            .unwrap();
        assert!(manifest
            .files
            .iter()
            .any(|f| f.path == "run.sh" && f.executable));
        fs::write(&script, b"#!/bin/sh\necho v2\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o600)).unwrap();
        let plan = repo.plan(&manifest.id, &work, None).unwrap();
        // Succeeds on initial check, post-staging check, and pre-write check (3 calls), then fails if called again.
        let mut remaining = 3usize;
        repo.restore_with_authorization(
            &manifest.id,
            &work,
            None,
            &plan.confirmation,
            false,
            || {
                ensure!(remaining > 0, "unexpected extra authorization call");
                remaining -= 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(fs::read_to_string(&script).unwrap(), "#!/bin/sh\necho v1\n");
        assert_eq!(
            fs::metadata(&script).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
