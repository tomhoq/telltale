use super::*;

// OpenSSH 7.8's client lists. With the kex list below, md5 of
// `kex;CIPHERS;MACS;COMPRESSION` is Salesforce's published hash for it.
const OPENSSH_78_KEX: &str = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,ext-info-c";
// OpenSSH 7.6 also offered group-exchange-sha1.
const OPENSSH_76_KEX: &str = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,ext-info-c";
const CIPHERS: &str = "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com";
const MACS: &str = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1";
const COMPRESSION: &str = "none,zlib@openssh.com,zlib";

/// Salesforce's hashes (salesforce/hassh, python/hasshGen): OpenSSH 7.8
/// (Debian) and 7.6 (Ubuntu 18.04).
const OPENSSH_78: &str = "ec7378c1a92f5a8dde7e8b7a1ddf33d1";
const OPENSSH_76: &str = "06046964c022c6407d15a27b12a6a4fb";

/// One unencrypted binary packet, padded to a multiple of 8 with at least 4
/// bytes of padding, as RFC 4253 section 6 has it.
fn packet(payload: &[u8]) -> Vec<u8> {
    let mut padding = 8 - (5 + payload.len()) % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut out = ((1 + payload.len() + padding) as u32)
        .to_be_bytes()
        .to_vec();
    out.push(padding as u8);
    out.extend_from_slice(payload);
    out.extend(std::iter::repeat(0).take(padding));
    out
}

/// A KEXINIT offering `kex` and OpenSSH 7.x's other client lists. The
/// server-to-client lists differ from the client-to-server ones, so reading
/// the wrong direction changes the hash.
fn kexinit_packet(kex: &str) -> Vec<u8> {
    let lists = [
        kex,
        "ssh-ed25519,rsa-sha2-512",
        CIPHERS,
        "aes256-ctr",
        MACS,
        "hmac-sha2-512",
        COMPRESSION,
        "none",
        "",
        "",
    ];
    let mut payload = vec![MSG_KEXINIT];
    payload.extend_from_slice(&[0x5a; 16]);
    for list in lists {
        payload.extend_from_slice(&(list.len() as u32).to_be_bytes());
        payload.extend_from_slice(list.as_bytes());
    }
    payload.push(0); // first_kex_packet_follows
    payload.extend_from_slice(&0u32.to_be_bytes()); // reserved
    packet(&payload)
}

fn client(banner: &str, kex: &str) -> Vec<u8> {
    let mut stream = format!("{banner}\r\n").into_bytes();
    stream.extend(kexinit_packet(kex));
    stream
}

fn algorithms_of(kex: &str) -> String {
    [kex, CIPHERS, MACS, COMPRESSION].join(";")
}

// ------------------------------------------------ the hash

#[test]
fn matches_salesforces_published_hashes() {
    assert_eq!(md5_hex(&algorithms_of(OPENSSH_78_KEX)), OPENSSH_78);
    assert_eq!(md5_hex(&algorithms_of(OPENSSH_76_KEX)), OPENSSH_76);
}

#[test]
fn reads_the_client_to_server_lists_after_the_banner() {
    let read = read(&client("SSH-2.0-OpenSSH_7.8p1 Debian-1", OPENSSH_78_KEX));
    assert_eq!(
        read,
        ClientStream::Ssh {
            banner: "SSH-2.0-OpenSSH_7.8p1 Debian-1".to_string(),
            kexinit: Kexinit::Algorithms(algorithms_of(OPENSSH_78_KEX)),
        }
    );
}

/// A bare LF ends the line too, and IGNORE and DEBUG before the KEXINIT are
/// skipped.
#[test]
fn a_bare_lf_and_ignore_packets_are_allowed() {
    let mut stream = b"SSH-2.0-Go\n".to_vec();
    stream.extend(packet(&[MSG_IGNORE, 0, 0, 0, 0]));
    stream.extend(packet(&[MSG_DEBUG, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    stream.extend(kexinit_packet(OPENSSH_78_KEX));
    let ClientStream::Ssh { banner, kexinit } = read(&stream) else {
        panic!()
    };
    assert_eq!(banner, "SSH-2.0-Go");
    assert_eq!(kexinit, Kexinit::Algorithms(algorithms_of(OPENSSH_78_KEX)));
}

#[test]
fn waits_for_the_rest() {
    let stream = client("SSH-2.0-OpenSSH_7.8", OPENSSH_78_KEX);
    assert_eq!(read(&stream[..2]), ClientStream::Waiting);
    assert_eq!(read(&stream[..10]), ClientStream::Waiting);
    for cut in [21, 24, 100, stream.len() - 1] {
        let ClientStream::Ssh { kexinit, .. } = read(&stream[..cut]) else {
            panic!("cut at {cut}")
        };
        assert_eq!(kexinit, Kexinit::Waiting, "cut at {cut}");
    }
}

#[test]
fn other_protocols_are_not_ssh() {
    assert_eq!(read(b"GET / HTTP/1.1\r\n\r\n"), ClientStream::NotSsh);
    assert_eq!(read(&[0x16, 0x03, 0x01, 0x02, 0x00]), ClientStream::NotSsh);
    assert_eq!(read(b"SSH\r\n"), ClientStream::NotSsh);
    // No line end within the 255 the RFC allows.
    assert_eq!(
        read(format!("SSH-2.0-{}", "a".repeat(300)).as_bytes()),
        ClientStream::NotSsh
    );
}

/// A first packet that is not a KEXINIT, a packet longer than any before key
/// exchange, a KEXINIT missing name-lists, an SSH-1 client: no fingerprint.
#[test]
fn anything_but_a_kexinit_is_missing() {
    let after = |bytes: &[u8]| {
        let mut stream = b"SSH-2.0-x\r\n".to_vec();
        stream.extend_from_slice(bytes);
        match read(&stream) {
            ClientStream::Ssh { kexinit, .. } => kexinit,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(after(&packet(&[21])), Kexinit::Missing);
    assert_eq!(after(&[0x7f, 0xff, 0xff, 0xff, 4]), Kexinit::Missing);
    let mut short = vec![MSG_KEXINIT];
    short.extend_from_slice(&[0; 16]);
    short.extend_from_slice(&3u32.to_be_bytes());
    short.extend_from_slice(b"abc");
    assert_eq!(after(&packet(&short)), Kexinit::Missing);

    let ClientStream::Ssh { kexinit, .. } = read(b"SSH-1.5-1.2.27\n\0\0\0\x10") else {
        panic!()
    };
    assert_eq!(kexinit, Kexinit::Missing);
}

#[test]
fn software_names_without_versions() {
    for (banner, name) in [
        ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "OpenSSH"),
        ("SSH-2.0-libssh_0.9.6", "libssh"),
        ("SSH-2.0-libssh-0.6.3", "libssh"),
        ("SSH-2.0-libssh2_1.9.0", "libssh2"),
        ("SSH-2.0-Go", "Go"),
        ("SSH-2.0-PuTTY_Release_0.78", "PuTTY"),
        (
            "SSH-2.0-Renci.SshNet.SshClient.0.0.1",
            "Renci.SshNet.SshClient",
        ),
        ("SSH-2.0-ssh2js1.11.0", "ssh2js"),
        ("SSH-2.0-wolfSSHv1.4.7", "wolfSSH"),
        ("SSH-2.0-nsssh2_6.0.0030 NetSarang Computer, Inc.", "nsssh2"),
        (
            "SSH-2.0-9.24 FlowSsh: Bitvise SSH Client (Tunnelier) 9.24 - BvSsh",
            "FlowSsh",
        ),
        (
            "SSH-1.99-3.2.9 SSH Secure Shell for Windows",
            "SSH Secure Shell for Windows",
        ),
    ] {
        assert_eq!(software(banner).as_deref(), Some(name), "{banner}");
    }
    assert_eq!(software("SSH-2.0-"), None);
    assert_eq!(software("gmp)"), None);
}

#[test]
fn versions_from_identification_strings() {
    for (banner, version) in [
        ("SSH-2.0-OpenSSH_7.6p1 Ubuntu-4", Some("7.6p1")),
        ("SSH-2.0-OpenSSH_7.5p1-hpn14v4", Some("7.5p1")),
        ("SSH-2.0-dropbear_2018.76", Some("2018.76")),
        ("SSH-2.0-paramiko_2.4.1", Some("2.4.1")),
        ("SSH-2.0-PuTTY_Release_0.78", Some("0.78")),
        ("SSH-2.0-wolfSSHv1.4.7", Some("1.4.7")),
        ("SSH-2.0-9.24 FlowSsh: Bitvise SSH Client", Some("9.24")),
        ("SSH-2.0-Go", None),
    ] {
        assert_eq!(super::version(banner).as_deref(), version, "{banner}");
    }
}

// ------------------------------------------------ the database

/// The hassh-clients layout.
const SEEN: &str = "hassh,observations,versions
f555226df1963d1d3c09daf865abdc9a,5330038,\"SSH-2.0-libssh_0.9.6, SSH-2.0-libssh_0.9.5\"
1616c6d18e845e7a01168a44591f7a35,280306,\"SSH-2.0-PUTTY, SSH-2.0-libssh2_1.9.0, SSH-2.0-libssh2_1.8.2\"
89da11ae925d8e42f773c1908a42c97c,118,\"SSH-2.0-phpseclib_1.0 (openssl, gmp)\"
5f904648ee8964bef0e8834012e26003,94146,\"SSH-2.0-PuTTY_Release_0.1, SSH-2.0-PUTTY_Release_0.2, SSH-2.0-PuTTY_Release_0.3, SSH-2.0-Go\"
a7a87fbe86774c2e40cc4a7ea2ab1b3c,259154,\"SSH-2.0-paramiko_1.8.1, SSH-2.0-PuTTY_Release_0.63, SSH-2.0-libssh2_1.8.2, SSH-2.0-OpenSSH_5.3\"
not-a-hash,1,SSH-2.0-Go
";

/// hasshGen's layout: OpenSSH 7.8 from two images, and a row whose hash is
/// not its algorithms'.
fn made() -> String {
    let algorithms = algorithms_of(OPENSSH_78_KEX);
    format!(
        "image,imageVersion,sshClient,sshClientVersion,clientIdentificationString,hassh,hasshVersion,hasshAlgorithms
alpine,edge,openssh-client,7.8_p1-r0,SSH-2.0-OpenSSH_7.8,{OPENSSH_78},1.0,\"{algorithms}\"
debian,sid-slim,openssh-client,1:7.8p1-1,SSH-2.0-OpenSSH_7.8p1 Debian-1,{OPENSSH_78},1.0,\"{algorithms}\"
debian,sid-slim,openssh-client,1:7.8p1-1,SSH-2.0-OpenSSH_7.8p1 Debian-1,{OPENSSH_76},1.0,\"{algorithms}\"
"
    )
}

fn db(files: &[&str]) -> HasshDb {
    let mut builder = Builder::default();
    for file in files {
        builder.add(file).unwrap();
    }
    builder.finish()
}

fn sample() -> HasshDb {
    db(&[SEEN])
}

fn shipped_db() -> HasshDb {
    HasshDb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("db/hassh")).unwrap()
}

fn seen_with<'a>(db: &'a HasshDb, hash: &str) -> &'a [String] {
    &db.get(hash).unwrap().seen_with
}

#[test]
fn seen_with_most_frequent_first_case_folded() {
    let db = sample();
    assert_eq!(
        seen_with(&db, "f555226df1963d1d3c09daf865abdc9a"),
        ["libssh"]
    );
    assert_eq!(
        seen_with(&db, "1616c6d18e845e7a01168a44591f7a35"),
        ["libssh2", "PUTTY"]
    );
    // PuTTY twice, PUTTY once: one product, spelt the common way.
    assert_eq!(
        seen_with(&db, "5f904648ee8964bef0e8834012e26003"),
        ["PuTTY", "Go"]
    );
    // The `, ` inside a comment does not make a product of `gmp)`.
    assert_eq!(
        seen_with(&db, "89da11ae925d8e42f773c1908a42c97c"),
        ["phpseclib"]
    );
    assert_eq!(db.entries.len(), 5, "the malformed hash is dropped");
}

/// Versions kept, one label per distinct one; a row whose hash is not the
/// md5 of its algorithms dropped.
#[test]
fn made_by_with_versions_and_checked_hashes() {
    let db = db(&[&made()]);
    let entry = db.get(OPENSSH_78).unwrap();
    assert_eq!(entry.made_by, ["OpenSSH 7.8", "OpenSSH 7.8p1"]);
    assert_eq!(entry.made_by_names, ["OpenSSH"]);
    assert!(db.get(OPENSSH_76).is_none());
}

#[test]
fn a_csv_of_neither_kind_is_refused() {
    assert!(Builder::default().add("hassh,label\nx,y\n").is_err());
    assert!(Builder::default().add("ja4,versions\nx,y\n").is_err());
}

/// Salesforce's 49 rows are 49 more test vectors for the hash itself.
#[test]
fn every_salesforce_row_is_the_md5_of_its_algorithms() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("db/hassh/hassh_fingerprints.csv");
    let mut reader = csv::Reader::from_path(path).unwrap();
    let mut rows = 0;
    for record in reader.deserialize::<HashMap<String, String>>() {
        let record = record.unwrap();
        assert_eq!(
            md5_hex(&record["hasshAlgorithms"]),
            record["hassh"],
            "{record:?}"
        );
        rows += 1;
    }
    assert_eq!(rows, 49);
}

#[test]
fn the_shipped_database_loads() {
    let db = shipped_db();
    assert!(db.entries.len() > 220, "{}", db.entries.len());
    let openssh_78 = db.get(OPENSSH_78).unwrap();
    assert_eq!(openssh_78.made_by, ["OpenSSH 7.8", "OpenSSH 7.8p1"]);
    assert_eq!(openssh_78.seen_with, ["OpenSSH"]);
    assert_eq!(
        db.get(OPENSSH_76).unwrap().made_by,
        ["OpenSSH 7.6p1", "OpenSSH 7.7p1"]
    );
    assert_eq!(seen_with(&db, "01ca35584ad5a1b66cf6a9846b5b2821"), ["Go"]);
    // Thousands of FlowSsh test-tool banners, one product.
    assert_eq!(
        seen_with(&db, "63bec3855e65ea71385ce2634bf2f234"),
        ["FlowSsh"]
    );
}

// ------------------------------------------------ on a session

fn shipped() -> Hassh {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("manifests");
    let manifest =
        MethodManifest::from_yaml(&std::fs::read_to_string(dir.join("hassh.yaml")).unwrap())
            .unwrap();
    let max_products = manifest.param("max-products", 3);
    Hassh {
        manifest,
        db: sample(),
        max_products,
        max_bytes: 16384,
    }
}

fn run_with(method: &Hassh, packets: &[(bool, &[u8])], is_final: bool) -> Outcome {
    let session = crate::adapters::http_request::test_support::session(packets);
    method
        .extract(&Context::new(&session, &[], is_final, false))
        .unwrap()
}

fn run(packets: &[(bool, &[u8])], is_final: bool) -> Outcome {
    run_with(&shipped(), packets, is_final)
}

fn get<'a>(outcome: &'a Outcome, key: &str) -> Option<&'a Evidence> {
    outcome.evidence().iter().find(|e| e.key == key)
}

/// Salesforce's OpenSSH 7.8 hash: made by OpenSSH 7.8, and seen with
/// OpenSSH only.
#[test]
fn a_known_client_is_labelled() {
    let mut method = shipped();
    method.db = shipped_db();

    let stream = client("SSH-2.0-OpenSSH_7.8p1 Debian-1", OPENSSH_78_KEX);
    let outcome = run_with(&method, &[(true, &stream)], false);
    assert!(matches!(outcome, Outcome::Complete(_)), "{outcome:?}");
    let label = get(&outcome, "client").unwrap();
    assert_eq!(
        (label.value.as_str(), label.confidence),
        ("OpenSSH 7.8 | OpenSSH 7.8p1", Confidence::Strong)
    );
    assert_eq!(get(&outcome, "hassh").unwrap().value, OPENSSH_78);
    assert_eq!(
        get(&outcome, "banner").unwrap().value,
        "SSH-2.0-OpenSSH_7.8p1 Debian-1"
    );
    assert!(get(&outcome, "banner-mismatch").is_none(), "{outcome:?}");
}

/// The same lists behind someone else's banner.
#[test]
fn a_banner_the_hash_was_never_seen_with_is_flagged() {
    let mut method = shipped();
    method.db = db(&[&format!(
        "hassh,observations,versions\n{OPENSSH_78},9,SSH-2.0-OpenSSH_7.8\n"
    )]);
    let stream = client("SSH-2.0-PuTTY_Release_0.78", OPENSSH_78_KEX);
    let outcome = run_with(&method, &[(true, &stream)], false);
    assert_eq!(
        get(&outcome, "banner-mismatch").unwrap().value,
        "says PuTTY, hash seen with OpenSSH"
    );
    assert_eq!(get(&outcome, "client").unwrap().value, "OpenSSH");
}

/// Several products: all of them, Weak, and a banner naming any one of them
/// is no mismatch. More than max-products: none.
#[test]
fn a_shared_hash_names_all_its_products_or_none() {
    let mut method = shipped();
    method.db = db(&[&format!(
        "hassh,observations,versions\n{OPENSSH_78},9,\"SSH-2.0-OpenSSH_7.8, SSH-2.0-Go, SSH-2.0-OpenSSH_7.9\"\n"
    )]);
    let stream = client("SSH-2.0-Go", OPENSSH_78_KEX);
    let outcome = run_with(&method, &[(true, &stream)], false);
    let label = get(&outcome, "client").unwrap();
    assert_eq!(
        (label.value.as_str(), label.confidence),
        ("OpenSSH | Go", Confidence::Weak)
    );
    assert!(get(&outcome, "banner-mismatch").is_none());

    method.max_products = 1;
    let outcome = run_with(&method, &[(true, &stream)], false);
    assert!(get(&outcome, "client").is_none(), "{outcome:?}");
    assert!(get(&outcome, "hassh").is_some());
}

/// Made by labels the hash even when something else was seen with it, but
/// is then only Likely; a banner is checked against what made it.
#[test]
fn made_by_wins_and_other_sightings_lower_it() {
    let mut method = shipped();
    method.db = db(&[
        &made(),
        &format!(
            "hassh,observations,versions\n{OPENSSH_78},40,\"SSH-2.0-OpenSSH_7.8, SSH-2.0-ZGrab\"\n"
        ),
    ]);
    let stream = client("SSH-2.0-ZGrab", OPENSSH_78_KEX);
    let outcome = run_with(&method, &[(true, &stream)], false);
    let label = get(&outcome, "client").unwrap();
    assert_eq!(
        (label.value.as_str(), label.confidence),
        ("OpenSSH 7.8 | OpenSSH 7.8p1", Confidence::Likely)
    );
    assert_eq!(
        get(&outcome, "banner-mismatch").unwrap().value,
        "says ZGrab, hash made by OpenSSH"
    );
}

#[test]
fn an_unknown_hash_is_still_reported() {
    let stream = client("SSH-2.0-OpenSSH_7.6p1 Ubuntu-4", OPENSSH_76_KEX);
    let outcome = run(&[(true, &stream)], false);
    assert!(matches!(outcome, Outcome::Complete(_)), "{outcome:?}");
    assert!(get(&outcome, "client").is_none());
    assert_eq!(get(&outcome, "hassh").unwrap().value, OPENSSH_76);
}

/// The banner on its own: Partial while the KEXINIT may still come, its
/// last word once the session is over.
#[test]
fn a_banner_without_a_kexinit() {
    let banner: &[u8] = b"SSH-2.0-Go\r\n";
    let outcome = run(&[(true, banner)], false);
    assert!(
        matches!(&outcome, Outcome::Partial(e) if e.len() == 1),
        "{outcome:?}"
    );
    assert_eq!(get(&outcome, "banner").unwrap().value, "SSH-2.0-Go");
    assert!(matches!(run(&[(true, banner)], true), Outcome::Complete(e) if e.len() == 1));
}

/// Banner and KEXINIT over several segments, the server's banner between
/// them: the client's bytes are joined, the server's never read.
#[test]
fn segments_are_joined_and_the_server_ignored() {
    let stream = client("SSH-2.0-OpenSSH_7.6p1", OPENSSH_76_KEX);
    let (a, rest) = stream.split_at(23);
    let (b, c) = rest.split_at(200);
    let server: &[u8] = b"SSH-2.0-OpenSSH_9.6\r\n";
    assert!(matches!(
        run(&[(true, a), (false, server), (true, b)], false),
        Outcome::Partial(_)
    ));
    let outcome = run(&[(true, a), (false, server), (true, b), (true, c)], false);
    assert_eq!(get(&outcome, "hassh").unwrap().value, OPENSSH_76);
    assert_eq!(
        get(&outcome, "banner").unwrap().value,
        "SSH-2.0-OpenSSH_7.6p1"
    );
}

/// HTTP, TLS: done from the first bytes with nothing to say, so the
/// registry stops invoking it.
#[test]
fn a_connection_that_is_not_ssh_is_done_at_once() {
    for first in [
        b"GET / HTTP/1.1\r\n\r\n".as_slice(),
        &[0x16, 0x03, 0x01, 0x02, 0x00],
    ] {
        let outcome = run(&[(true, first)], false);
        assert!(
            matches!(&outcome, Outcome::Complete(e) if e.is_empty()),
            "{outcome:?}"
        );
    }
    assert!(matches!(run(&[], false), Outcome::NoMatch));
    assert!(matches!(run(&[], true), Outcome::Complete(e) if e.is_empty()));
}
