//! What the client's first bytes ask for: `db/scanner.yaml`'s `probes`.
//!
//! Each rule names an activity (`exploit attempt`, `secret hunting`, ...)
//! and fires when any one of its matchers matches. Matching is ASCII
//! case-insensitive throughout. Paths are matched percent-decoded, so
//! `%2e%2e%2f` is `../`; `+` is left as it is. The `contains` matchers of
//! every rule are compiled into one automaton each, so a pass reads the
//! client's bytes once whatever the number of rules.
//!
//! Strings in the database are bytes: a `"\x16\x03"` escape in a
//! double-quoted YAML string is the bytes 0x16 0x03.

use aho_corasick::AhoCorasick;
use pf_core::{Confidence, DatabaseSpec, Error, Result};
use serde::Deserialize;

use crate::db::Database;

/// One `probes:` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ProbeRule {
    /// What the probe is, shown in `probe`: `PHPUnit eval-stdin RCE
    /// (CVE-2017-9841)`.
    pub name: String,
    /// What it says the client is doing, shown in `activity`.
    pub activity: String,
    pub confidence: Confidence,
    /// The tool the probe is particular to, if it is (Nmap's service
    /// probes). Named in `activity`, never as `client`: the connection is
    /// the OS's own.
    #[serde(default)]
    pub tool: Option<String>,
    /// Only when the destination port is one of these.
    #[serde(default)]
    pub ports: Vec<u16>,
    /// HTTP: the request method is one of these.
    #[serde(default)]
    pub http_methods: Vec<String>,
    /// HTTP: the request target, decoded, starts with one of these.
    #[serde(default)]
    pub path_prefix: Vec<String>,
    /// HTTP: the request target, decoded, contains one of these.
    #[serde(default)]
    pub path_contains: Vec<String>,
    /// HTTP: the request head, headers included, contains one of these.
    #[serde(default)]
    pub head_contains: Vec<String>,
    /// Any protocol: the client's bytes start with one of these.
    #[serde(default)]
    pub payload_prefix: Vec<String>,
    /// Any protocol: the client's bytes contain one of these.
    #[serde(default)]
    pub payload_contains: Vec<String>,
    /// Any protocol: the client's bytes are exactly one of these (Nmap's
    /// bare probes, `GET / HTTP/1.0\r\n\r\n`).
    #[serde(default)]
    pub payload_exact: Vec<String>,
}

impl ProbeRule {
    /// The activity, with the tool when the probe names one.
    pub fn activity_label(&self) -> String {
        match &self.tool {
            Some(tool) => format!("{} ({tool})", self.activity),
            None => self.activity.clone(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct ScannerDbFile {
    #[serde(default)]
    probes: Vec<ProbeRule>,
}

/// One automaton over every rule's patterns of one matcher kind.
#[derive(Debug, Default)]
struct Automaton {
    automaton: Option<AhoCorasick>,
    /// The rule each pattern belongs to, by pattern id.
    rule_of: Vec<usize>,
}

impl Automaton {
    fn build(rules: &[ProbeRule], patterns: impl Fn(&ProbeRule) -> &Vec<String>) -> Result<Self> {
        let mut rule_of = Vec::new();
        let mut all = Vec::new();
        for (index, rule) in rules.iter().enumerate() {
            for pattern in patterns(rule) {
                rule_of.push(index);
                all.push(bytes(pattern));
            }
        }
        if all.is_empty() {
            return Ok(Self::default());
        }
        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&all)
            .map_err(|e| Error::Database {
                method: "scanner".into(),
                reason: e.to_string(),
            })?;
        Ok(Self {
            automaton: Some(automaton),
            rule_of,
        })
    }

    fn mark(&self, haystack: &[u8], fired: &mut [bool]) {
        let Some(automaton) = &self.automaton else { return };
        for found in automaton.find_overlapping_iter(haystack) {
            fired[self.rule_of[found.pattern().as_usize()]] = true;
        }
    }
}

/// The probe rules, ready to match.
#[derive(Debug, Default)]
pub struct ScannerDb {
    rules: Vec<ProbeRule>,
    path_contains: Automaton,
    head_contains: Automaton,
    payload_contains: Automaton,
    /// Per rule, its prefix and exact patterns as lowercase bytes.
    path_prefix: Vec<Vec<Vec<u8>>>,
    payload_prefix: Vec<Vec<Vec<u8>>>,
    payload_exact: Vec<Vec<Vec<u8>>>,
}

impl Database for ScannerDb {
    const FORMATS: &'static [&'static str] = &["rules"];

    fn load(text: &str, _spec: &DatabaseSpec) -> Result<Self> {
        let file: ScannerDbFile = serde_yaml::from_str(text)?;
        Self::new(file.probes)
    }
}

impl ScannerDb {
    pub fn new(rules: Vec<ProbeRule>) -> Result<Self> {
        let lower = |patterns: &Vec<String>| -> Vec<Vec<u8>> { patterns.iter().map(|p| lowercase(&bytes(p))).collect() };
        Ok(Self {
            path_contains: Automaton::build(&rules, |r| &r.path_contains)?,
            head_contains: Automaton::build(&rules, |r| &r.head_contains)?,
            payload_contains: Automaton::build(&rules, |r| &r.payload_contains)?,
            path_prefix: rules.iter().map(|r| lower(&r.path_prefix)).collect(),
            payload_prefix: rules.iter().map(|r| lower(&r.payload_prefix)).collect(),
            payload_exact: rules.iter().map(|r| lower(&r.payload_exact)).collect(),
            rules,
        })
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Every rule the client's bytes match, in database order. `stream` is
    /// what it sent (up to the byte cap); `head` its HTTP request head, when
    /// it is one; `port` the destination port. `whole` says the stream is
    /// all it will send, which `payload-exact` needs: `\r\n\r\n` is Nmap's
    /// probe only if nothing follows it.
    pub fn matches(&self, stream: &[u8], head: Option<&[u8]>, port: u16, whole: bool) -> Vec<&ProbeRule> {
        let mut fired = vec![false; self.rules.len()];

        let stream_lower = lowercase(stream);
        self.payload_contains.mark(stream, &mut fired);
        for (index, patterns) in self.payload_prefix.iter().enumerate() {
            fired[index] |= patterns.iter().any(|p| stream_lower.starts_with(p));
        }
        if whole {
            for (index, patterns) in self.payload_exact.iter().enumerate() {
                fired[index] |= patterns.contains(&stream_lower);
            }
        }

        if let Some(head) = head {
            self.head_contains.mark(head, &mut fired);
            if let Some((method, target)) = request_line(head) {
                let path = lowercase(&percent_decode(target));
                self.path_contains.mark(&path, &mut fired);
                for (index, patterns) in self.path_prefix.iter().enumerate() {
                    fired[index] |= patterns.iter().any(|p| path.starts_with(p));
                }
                for (index, rule) in self.rules.iter().enumerate() {
                    fired[index] |= rule.http_methods.iter().any(|m| m.as_bytes() == method);
                }
            }
        }

        self.rules
            .iter()
            .zip(fired)
            .filter(|(rule, fired)| *fired && (rule.ports.is_empty() || rule.ports.contains(&port)))
            .map(|(rule, _)| rule)
            .collect()
    }
}

/// The `probe` value: the rules that fired, strongest first, then what the
/// client sent: its request line, or its first bytes escaped.
pub(super) fn describe(matched: &[&ProbeRule], stream: &[u8], head: Option<&[u8]>) -> String {
    let mut rules: Vec<&&ProbeRule> = matched.iter().collect();
    rules.sort_by_key(|rule| std::cmp::Reverse(rule.confidence));
    let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
    let sent = match head {
        Some(head) => {
            let line = head.split(|&b| b == b'\n').next().unwrap_or(head);
            escape(line.strip_suffix(b"\r").unwrap_or(line), 160)
        }
        None => escape(stream, 48),
    };
    format!("{}: {sent}", names.join(", "))
}

/// Method and request target of an HTTP request line.
fn request_line(head: &[u8]) -> Option<(&[u8], &[u8])> {
    let line = head.split(|&b| b == b'\n').next()?;
    let mut parts = line.split(|&b| b == b' ').filter(|p| !p.is_empty());
    Some((parts.next()?, parts.next()?))
}

/// `%XX` decoded, once. Anything else, a stray `%` included, stays.
fn percent_decode(target: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(target.len());
    let mut i = 0;
    while i < target.len() {
        if target[i] == b'%' && i + 2 < target.len() {
            if let (Some(hi), Some(lo)) = (hex(target[i + 1]), hex(target[i + 2])) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        out.push(target[i]);
        i += 1;
    }
    out
}

fn lowercase(bytes: &[u8]) -> Vec<u8> {
    bytes.to_ascii_lowercase()
}

/// A database string as bytes: each character up to U+00FF is that byte
/// (so a YAML `\xNN` escape is byte NN), anything above in UTF-8.
fn bytes(pattern: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(pattern.len());
    for c in pattern.chars() {
        match u8::try_from(u32::from(c)) {
            Ok(byte) => out.push(byte),
            Err(_) => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

/// Printable ASCII as it is, everything else `\xNN` (`\r`, `\n` as such),
/// at most `max` input bytes, `...` when cut.
fn escape(bytes: &[u8], max: usize) -> String {
    let mut out = String::new();
    for &b in bytes.iter().take(max) {
        match b {
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    if bytes.len() > max {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_is_one_pass_and_keeps_strays() {
        assert_eq!(percent_decode(b"/cgi-bin/.%2e/.%2e/bin/sh"), b"/cgi-bin/../../bin/sh");
        assert_eq!(percent_decode(b"/nice%20ports%2C/Tri%6Eity.txt%2ebak"), b"/nice ports,/Trinity.txt.bak");
        assert_eq!(percent_decode(b"/a%252e"), b"/a%2e", "decoded once");
        assert_eq!(percent_decode(b"/100%"), b"/100%");
        assert_eq!(percent_decode(b"/%zz%4"), b"/%zz%4");
    }

    #[test]
    fn yaml_escapes_are_bytes() {
        assert_eq!(bytes("\x16\x03"), [0x16, 0x03]);
        assert_eq!(bytes("\u{ff}SMB"), [0xff, b'S', b'M', b'B']);
    }

    #[test]
    fn escape_shows_bytes_and_cuts() {
        assert_eq!(escape(b"GET /\r\n\xff", 64), "GET /\\r\\n\\xff");
        assert_eq!(escape(b"abcdef", 3), "abc...");
    }
}
