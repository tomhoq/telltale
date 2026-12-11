//! HASSH: Salesforce's SSH client fingerprint, computed in-process from the
//! client's `SSH_MSG_KEXINIT`.
//!
//! `hassh = md5(kex;enc;mac;comp)`: four of the name-lists the client's
//! KEXINIT offers, as sent (comma-separated, in its order of preference),
//! joined with `;`: key exchange, then encryption, MAC and compression from
//! client to server. KEXINIT goes out before any key is agreed, so it is
//! plaintext on every SSH connection. MD5 because the published hashes use
//! it.
//!
//! Like `ja4h`, this is how the client behaves: the lists come from the SSH
//! library it was built with. The identification string it sends first
//! (`SSH-2.0-OpenSSH_9.6`) is what it says it is; anyone can set that, and
//! bots do (Go clients sending `PuTTY_Release_0.<random>`). Both are
//! reported, and so is a disagreement between them.
//!
//! The database is a directory of CSV files of two kinds, told apart by
//! their columns (see [`Builder::add`]):
//! - made by: hashes Salesforce's hasshGen computed by running each client
//!   (`hassh_fingerprints.csv`, 49 builds of OpenSSH, Dropbear and
//!   Paramiko). Verified, and with versions: `OpenSSH 7.6p1`. Strong when
//!   one product made the hash and no other was ever seen with it.
//! - seen with: hashes listed with the identification strings seen alongside
//!   them from clients logging in on port 22 (`hassh-client.csv`). Its
//!   labels are those strings' software names: what the clients claimed,
//!   gathered over many connections, never checked. One product is Likely, a
//!   few are all reported, Weak, and more than `max-products` none (several
//!   libraries' defaults share the hash, so it names none of them).
//!
//! A hash in both is labelled from the first; the second only lowers its
//! confidence when it saw other products with it.
//!
//! Only the client's side (`hassh`), not the server's (`hasshServer`): the
//! endpoint telltale judges is the one that connected.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use md5::{Digest, Md5};
use pf_core::{
    Confidence, Context, Endpoint, Error, Evidence, Method, MethodManifest, Outcome, Result,
};

use super::http_request::initiator_stream;

/// RFC 4253 section 12.
const MSG_IGNORE: u8 = 2;
const MSG_DEBUG: u8 = 4;
const MSG_KEXINIT: u8 = 20;
/// RFC 4253 section 4.2: the identification line is at most 255 characters,
/// CR LF included.
const MAX_ID_LINE: usize = 255;
/// RFC 4253 section 6.1: the largest packet an implementation must accept.
/// A longer one before key exchange is not SSH.
const MAX_PACKET: usize = 35000;
/// KEXINIT's name-lists, in wire order (RFC 4253 section 7.1).
const NAME_LISTS: usize = 10;
/// The four HASSH reads, by position in [`NAME_LISTS`]: kex_algorithms,
/// encryption, MAC and compression client to server.
const HASSH_LISTS: [usize; 4] = [0, 2, 4, 6];
/// The manifest's `database.format`: `database.path` is a directory.
const FORMAT: &str = "hassh-csv-dir";

/// What the client has sent so far, read as SSH.
#[derive(Debug, PartialEq, Eq)]
enum ClientStream {
    /// Too few bytes to tell whether it is SSH.
    Waiting,
    /// Not an SSH client: nothing to read, now or later.
    NotSsh,
    /// Its identification string, and its KEXINIT once that is in.
    Ssh { banner: String, kexinit: Kexinit },
}

#[derive(Debug, PartialEq, Eq)]
enum Kexinit {
    /// Not all of it has arrived.
    Waiting,
    /// Something else came first, or it does not parse: it never will.
    Missing,
    /// `kex;enc;mac;comp`, the string HASSH hashes.
    Algorithms(String),
}

/// The client's stream: its identification line, then binary packets.
fn read(stream: &[u8]) -> ClientStream {
    let shown = &stream[..stream.len().min(4)];
    if !b"SSH-".starts_with(shown) {
        return ClientStream::NotSsh;
    }
    let Some(end) = stream.iter().take(MAX_ID_LINE).position(|&b| b == b'\n') else {
        return if stream.len() >= MAX_ID_LINE {
            ClientStream::NotSsh
        } else {
            ClientStream::Waiting
        };
    };
    let line = &stream[..end];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let banner = String::from_utf8_lossy(line).into_owned();
    // SSH-1.5 and older frame their packets differently; 1.99 is a version
    // 2 client that would also speak 1.
    let kexinit = if banner.starts_with("SSH-2.0-") || banner.starts_with("SSH-1.99-") {
        kexinit(&stream[end + 1..])
    } else {
        Kexinit::Missing
    };
    ClientStream::Ssh { banner, kexinit }
}

/// The first packet after the identification line, skipping IGNORE and
/// DEBUG (which the RFC allows at any time). Before key exchange there is no
/// MAC and no encryption: `uint32 packet_length`, `byte padding_length`, the
/// payload, the padding.
fn kexinit(mut bytes: &[u8]) -> Kexinit {
    loop {
        let Some(header) = bytes.get(..5) else {
            return Kexinit::Waiting;
        };
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let padding = header[4] as usize;
        // The payload holds at least the message type.
        if length > MAX_PACKET || length < padding + 2 {
            return Kexinit::Missing;
        }
        let Some(packet) = bytes.get(4..4 + length) else {
            return Kexinit::Waiting;
        };
        let payload = &packet[1..length - padding];
        match payload[0] {
            MSG_IGNORE | MSG_DEBUG => bytes = &bytes[4 + length..],
            MSG_KEXINIT => {
                return algorithms(&payload[1..]).map_or(Kexinit::Missing, Kexinit::Algorithms)
            }
            _ => return Kexinit::Missing,
        }
    }
}

/// KEXINIT after its type byte: a 16-byte cookie, then ten name-lists, each
/// a `uint32` length and that many US-ASCII bytes. All ten must be there,
/// so a packet that only looks like one is not fingerprinted.
fn algorithms(body: &[u8]) -> Option<String> {
    let mut rest = body.get(16..)?;
    let mut lists = Vec::with_capacity(NAME_LISTS);
    for _ in 0..NAME_LISTS {
        let length = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let list = rest.get(4..4 + length)?;
        if !list.is_ascii() {
            return None;
        }
        lists.push(std::str::from_utf8(list).ok()?);
        rest = &rest[4 + length..];
    }
    Some(HASSH_LISTS.map(|i| lists[i]).join(";"))
}

fn md5_hex(text: &str) -> String {
    Md5::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// An identification string's software field, after `SSH-<protocol>-` and
/// before any comment, and the comment.
fn software_field(banner: &str) -> Option<(&str, &str)> {
    let (_protocol, rest) = banner.strip_prefix("SSH-")?.split_once('-')?;
    Some(rest.split_once(' ').unwrap_or((rest, "")))
}

/// The software an identification string names, without its version:
/// `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3` is `OpenSSH`, `SSH-2.0-libssh2_1.9.0`
/// `libssh2`, `SSH-2.0-Renci.SshNet.SshClient.0.0.1`
/// `Renci.SshNet.SshClient`. Bitvise's FlowSsh puts its version first and
/// its name in the comment (`SSH-2.0-9.24 FlowSsh: Bitvise SSH Client`):
/// the name is then the comment, up to a colon. `None` for anything that is
/// not an identification string, or names nothing.
fn software(banner: &str) -> Option<String> {
    let (software, comment) = software_field(banner)?;
    let name = if software.starts_with(|c: char| c.is_ascii_digit()) {
        comment.split(':').next().unwrap_or("").trim()
    } else {
        software.split(['_', '-']).next().unwrap_or("")
    };
    let name = without_version(name);
    (!name.is_empty()).then(|| name.to_string())
}

/// The version an identification string gives: the first number after the
/// name, up to a `-` or `_`. `OpenSSH_7.5p1-hpn14v4` is `7.5p1`,
/// `PuTTY_Release_0.78` `0.78`, `wolfSSHv1.4.7` `1.4.7`, FlowSsh's leading
/// `9.24` itself. `None` when there is none (`SSH-2.0-Go`).
fn version(banner: &str) -> Option<String> {
    let (software, _comment) = software_field(banner)?;
    let after = if software.starts_with(|c: char| c.is_ascii_digit()) {
        software
    } else if let Some(at) = software.find(['_', '-']) {
        &software[at + 1..]
    } else {
        // Glued to the name.
        &software[without_version(software).len()..]
    };
    let start = after.find(|c: char| c.is_ascii_digit())?;
    let version = after[start..].split(['-', '_']).next()?;
    Some(version.to_string())
}

/// `ssh2js1.11.0` -> `ssh2js`, `wolfSSHv1.4.7` -> `wolfSSH`: a trailing
/// dotted version comes off, and a `v` just before it. A trailing number with
/// no dot is part of the name (`libssh2`, `nsssh2`).
fn without_version(name: &str) -> &str {
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if !name[stem.len()..].contains('.') {
        return name;
    }
    match stem.strip_suffix(['v', 'V']) {
        Some(before) if before.ends_with(|c: char| c.is_ascii_alphabetic()) => before,
        _ => stem,
    }
}

/// What the database files say about one hash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Entry {
    /// The clients that produced it when run, with their versions
    /// (`OpenSSH 7.6p1`), sorted.
    made_by: Vec<String>,
    /// Their software names, sorted: what a banner is checked against.
    made_by_names: Vec<String>,
    /// Software named by the identification strings seen with it, most
    /// frequent first (counted over distinct strings: the file has no
    /// per-string counts), then by name.
    seen_with: Vec<String>,
}

/// Every hash the database directory knows.
#[derive(Debug, Clone, Default)]
pub struct HasshDb {
    entries: HashMap<String, Entry>,
}

impl HasshDb {
    /// Every `.csv` in `dir`, in name order.
    fn load_dir(dir: &Path) -> std::result::Result<Self, String> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "csv"))
            .collect();
        files.sort();
        if files.is_empty() {
            return Err(format!("{}: no .csv files", dir.display()));
        }
        let mut builder = Builder::default();
        for file in files {
            let text =
                std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            builder
                .add(&text)
                .map_err(|reason| format!("{}: {reason}", file.display()))?;
        }
        Ok(builder.finish())
    }

    fn get(&self, hassh: &str) -> Option<&Entry> {
        self.entries.get(hassh)
    }
}

/// Rows gathered across files, merged per hash by [`Builder::finish`].
#[derive(Default)]
struct Builder {
    /// hash -> (labels with versions, software names)
    made: HashMap<String, (BTreeSet<String>, BTreeSet<String>)>,
    /// hash -> lowercase name -> (strings naming it, spellings with counts)
    seen: HashMap<String, HashMap<String, (usize, Vec<(String, usize)>)>>,
}

impl Builder {
    /// One CSV file, either kind:
    /// - made by, hasshGen's columns: `hassh`, `clientIdentificationString`
    ///   and, when present, `hasshAlgorithms`, which the hash is checked
    ///   against (a row whose hash is not the md5 of its algorithms is
    ///   dropped).
    /// - seen with, hassh-clients' columns: `hassh`, `versions`, the
    ///   identification strings joined with `, `. A string can itself
    ///   contain `, ` (`SSH-2.0-phpseclib_1.0 (openssl, gmp)`), so a piece
    ///   that does not start with `SSH-` is the rest of the one before it,
    ///   and dropped with it: only the software name is kept, and that comes
    ///   before any comment. Names differing only in case (`PuTTY`, `PUTTY`)
    ///   are one product, spelt as most strings spell it.
    ///
    /// A malformed row is dropped, not the whole file.
    fn add(&mut self, text: &str) -> std::result::Result<(), String> {
        let mut reader = csv::ReaderBuilder::new()
            .flexible(true)
            .from_reader(text.as_bytes());
        let header = reader.headers().map_err(|e| e.to_string())?.clone();
        let find = |name: &str| {
            header
                .iter()
                .position(|h| h.trim().eq_ignore_ascii_case(name))
        };
        let hash_column = find("hassh").ok_or("no `hassh` column")?;
        let made_by = find("clientIdentificationString");
        let versions = find("versions");
        if made_by.is_none() && versions.is_none() {
            return Err(
                "neither `clientIdentificationString` nor `versions`: not a HASSH database".into(),
            );
        }
        let algorithms = find("hasshAlgorithms");

        for record in reader.records() {
            let Ok(record) = record else { continue };
            let Some(hash) = record.get(hash_column).map(str::trim) else {
                continue;
            };
            if hash.len() != 32 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let hash = hash.to_ascii_lowercase();
            if let Some(column) = made_by {
                let checked = algorithms
                    .and_then(|a| record.get(a))
                    .map_or(true, |a| md5_hex(a) == hash);
                let banner = record.get(column).unwrap_or("");
                let Some(name) = software(banner).filter(|_| checked) else {
                    continue;
                };
                let label = match version(banner) {
                    Some(version) => format!("{name} {version}"),
                    None => name.clone(),
                };
                let (labels, names) = self.made.entry(hash).or_default();
                labels.insert(label);
                names.insert(name);
            } else if let Some(column) = versions {
                let seen = self.seen.entry(hash).or_default();
                for name in record
                    .get(column)
                    .unwrap_or("")
                    .split(", ")
                    .filter_map(software)
                {
                    let (count, spellings) = seen.entry(name.to_lowercase()).or_default();
                    *count += 1;
                    match spellings.iter_mut().find(|(s, _)| *s == name) {
                        Some((_, n)) => *n += 1,
                        None => spellings.push((name, 1)),
                    }
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> HasshDb {
        let mut entries: HashMap<String, Entry> = HashMap::new();
        for (hash, (labels, names)) in self.made {
            let entry = entries.entry(hash).or_default();
            entry.made_by = labels.into_iter().collect();
            entry.made_by_names = names.into_iter().collect();
        }
        for (hash, seen) in self.seen {
            let mut names: Vec<(usize, String)> = seen
                .into_values()
                .map(|(count, mut spellings)| {
                    // Stable: on a tie, the spelling seen first.
                    spellings.sort_by_key(|(_, n)| Reverse(*n));
                    (count, spellings.swap_remove(0).0)
                })
                .collect();
            if names.is_empty() {
                continue;
            }
            names.sort_by(|(a, x), (b, y)| {
                b.cmp(a)
                    .then_with(|| x.to_lowercase().cmp(&y.to_lowercase()))
            });
            entries.entry(hash).or_default().seen_with =
                names.into_iter().map(|(_, n)| n).collect();
        }
        HasshDb { entries }
    }
}

/// What to report for a hash the database knows.
#[derive(Debug)]
struct Known<'a> {
    /// The `client` value.
    label: String,
    /// The software names a banner is checked against.
    names: &'a [String],
    confidence: Confidence,
    /// How the names relate to the hash, for the mismatch flag.
    relation: &'static str,
}

pub struct Hassh {
    manifest: MethodManifest,
    db: HasshDb,
    /// A hash with more products than this names none of them.
    max_products: usize,
    /// Cap on how much of the client's stream is read for the KEXINIT.
    max_bytes: usize,
}

pub fn build(manifest: MethodManifest, manifest_dir: &Path) -> Result<Box<dyn Method>> {
    let bad = |reason: String| Error::Database {
        method: manifest.name.clone(),
        reason,
    };
    let db = match &manifest.database {
        None => HasshDb::default(),
        Some(spec) if spec.format != FORMAT => {
            return Err(bad(format!(
                "format `{}` not supported (expected {FORMAT})",
                spec.format
            )))
        }
        Some(spec) => HasshDb::load_dir(&manifest_dir.join(&spec.path)).map_err(bad)?,
    };
    let max_products = manifest.param("max-products", 3);
    let max_bytes = manifest.param("max-bytes", 16384);
    Ok(Box::new(Hassh {
        manifest,
        db,
        max_products,
        max_bytes,
    }))
}

impl Hassh {
    /// Made by first: verified, and versioned. Strong only when one product
    /// made it and nothing else was seen with it. Otherwise seen with, up to
    /// `max-products`.
    fn known<'a>(&self, entry: &'a Entry) -> Option<Known<'a>> {
        if !entry.made_by.is_empty() {
            let names = entry.made_by_names.as_slice();
            let others = entry
                .seen_with
                .iter()
                .any(|seen| !names.iter().any(|n| n.eq_ignore_ascii_case(seen)));
            let confidence = if names.len() == 1 && !others {
                Confidence::Strong
            } else {
                Confidence::Likely
            };
            return (names.len() <= self.max_products).then(|| Known {
                label: entry.made_by.join(" | "),
                names,
                confidence,
                relation: "made by",
            });
        }
        let names = entry.seen_with.as_slice();
        if names.is_empty() || names.len() > self.max_products {
            return None;
        }
        Some(Known {
            label: names.join(" | "),
            names,
            confidence: if names.len() == 1 {
                Confidence::Likely
            } else {
                Confidence::Weak
            },
            relation: "seen with",
        })
    }

    /// Adds the item only when the manifest declares its key, so a raw field
    /// (`hassh`, `banner`) can be commented out of the output without the
    /// registry warning about undeclared evidence on every session.
    fn emit(
        &self,
        evidence: &mut Vec<Evidence>,
        subject: Endpoint,
        key: &str,
        value: String,
        confidence: Confidence,
    ) {
        if self.manifest.output.declares(key) {
            evidence.push(Evidence::new(self.name(), subject, key, value, confidence));
        }
    }
}

impl Method for Hassh {
    fn manifest(&self) -> &MethodManifest {
        &self.manifest
    }

    fn extract(&self, ctx: &Context<'_>) -> Result<Outcome> {
        let stream = initiator_stream(ctx, self.max_bytes);
        // Nothing more will come to wait for.
        let over = ctx.is_final || stream.len() >= self.max_bytes;
        let (banner, kexinit) = match read(&stream) {
            ClientStream::Waiting if !over => return Ok(Outcome::NoMatch),
            // Not SSH from its first bytes (HTTP, TLS, ...): done, rather
            // than looked at again on every packet.
            ClientStream::Waiting | ClientStream::NotSsh => {
                return Ok(Outcome::Complete(Vec::new()))
            }
            ClientStream::Ssh { banner, kexinit } => (banner, kexinit),
        };

        let subject = ctx.session.initiator;
        let mut evidence = Vec::new();
        self.emit(
            &mut evidence,
            subject,
            "banner",
            banner.clone(),
            Confidence::Weak,
        );
        let algorithms = match kexinit {
            Kexinit::Algorithms(algorithms) => algorithms,
            Kexinit::Waiting if !over => return Ok(Outcome::Partial(evidence)),
            Kexinit::Waiting | Kexinit::Missing => return Ok(Outcome::Complete(evidence)),
        };
        let hassh = md5_hex(&algorithms);

        if let Some(known) = self.db.get(&hassh).and_then(|entry| self.known(entry)) {
            self.emit(
                &mut evidence,
                subject,
                "client",
                known.label,
                known.confidence,
            );
            // What the banner says against what made, or came with, this hash.
            if let Some(claimed) = software(&banner) {
                if !known.names.iter().any(|n| n.eq_ignore_ascii_case(&claimed)) {
                    let mismatch = format!(
                        "says {claimed}, hash {} {}",
                        known.relation,
                        known.names.join(" | ")
                    );
                    self.emit(
                        &mut evidence,
                        subject,
                        "banner-mismatch",
                        mismatch,
                        known.confidence,
                    );
                }
            }
        }
        self.emit(&mut evidence, subject, "hassh", hassh, Confidence::Weak);
        // A connection has one KEXINIT before its first key exchange; a
        // rekey later is encrypted.
        Ok(Outcome::Complete(evidence))
    }
}

#[cfg(test)]
mod tests;
