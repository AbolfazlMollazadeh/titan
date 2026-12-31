//! Identities, pairing tokens and TLS 1.3 configuration.
//!
//! Both peers hold a self-signed certificate. The token given to the foreign
//! operator carries the SHA-256 of the server certificate and a one-time
//! enrollment secret. After enrollment both sides pin each other's certificate
//! and every connection is mutually authenticated TLS 1.3 (or QUIC, which
//! embeds TLS 1.3). Only rustls/AWS-LC primitives are used.
use crate::config::{Identity, Secret};
use aws_lc_rs::{digest, hmac, rand::SecureRandom};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD as B64, URL_SAFE_NO_PAD as B64URL};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use std::sync::Arc;

pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-titan-enroll-v1";
/// Version 1 carries no ports.
const TOKEN_V1: &str = "titan1_";
const TOKEN_PREFIX: &str = "titan2_";

pub fn random(buf: &mut [u8]) {
    // Failure means the kernel CSPRNG is unavailable; continuing is unsafe.
    aws_lc_rs::rand::SystemRandom::new().fill(buf).expect("system random generator unavailable");
}
pub fn random_f64() -> f64 {
    let mut b = [0u8; 4];
    random(&mut b);
    f64::from(u32::from_ne_bytes(b)) / f64::from(u32::MAX)
}
pub fn encode(b: &[u8]) -> String {
    B64.encode(b)
}
pub fn decode(s: &str) -> Result<Vec<u8>, String> {
    B64.decode(s).map_err(|_| "invalid base64 data".into())
}
pub fn fingerprint(cert: &[u8]) -> [u8; 32] {
    let mut o = [0; 32];
    o.copy_from_slice(digest::digest(&digest::SHA256, cert).as_ref());
    o
}

pub fn generate_identity() -> Result<Identity, String> {
    let e = |e: rcgen::Error| format!("certificate generation failed: {e}");
    let key = rcgen::KeyPair::generate().map_err(e)?;
    let mut p = rcgen::CertificateParams::new(vec!["titan".into()]).map_err(e)?;
    p.distinguished_name = rcgen::DistinguishedName::new();
    // Trust comes from pinning, not from the validity period.
    p.not_before = rcgen::date_time_ymd(2020, 1, 1);
    p.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let cert = p.self_signed(&key).map_err(e)?;
    Ok(Identity { cert: encode(cert.der()), key: Secret(encode(&key.serialize_der())) })
}

pub struct Token {
    pub fingerprint: [u8; 32],
    pub secret: [u8; 32],
    /// Target ports the Iran server forwards to, in `allow_ports` syntax.
    pub ports: String,
}
impl Token {
    pub fn encode(&self) -> String {
        let mut b = Vec::with_capacity(68);
        b.extend(self.fingerprint);
        b.extend(self.secret);
        b.extend(self.ports.as_bytes());
        let sum = fingerprint(&b);
        b.extend(&sum[..4]); // catches copy/paste damage early
        format!("{TOKEN_PREFIX}{}", B64URL.encode(b))
    }
    pub fn decode(s: &str) -> Result<Self, String> {
        let bad = || "invalid pairing token".to_string();
        let s = s.trim();
        let old = s.strip_prefix(TOKEN_V1);
        let b = B64URL.decode(old.or_else(|| s.strip_prefix(TOKEN_PREFIX)).ok_or_else(bad)?).map_err(|_| bad())?;
        let end = b.len().checked_sub(4).filter(|n| *n == 64 || (*n > 64 && old.is_none())).ok_or_else(bad)?;
        if fingerprint(&b[..end])[..4] != b[end..] {
            return Err(bad());
        }
        let ports = String::from_utf8(b[64..end].to_vec()).map_err(|_| bad())?;
        crate::ports::parse_allow(&ports).map_err(|_| bad())?;
        let mut t = Token { fingerprint: [0; 32], secret: [0; 32], ports };
        t.fingerprint.copy_from_slice(&b[..32]);
        t.secret.copy_from_slice(&b[32..64]);
        Ok(t)
    }
}

/// What the foreign end of a WireGuard tunnel needs, made on Iran. Keys are X25519 keys as
/// WireGuard defines them; Iran keeps only the public key that belongs to `private`.
pub struct WgToken {
    pub private: [u8; 32],
    pub peer: [u8; 32],
    pub psk: [u8; 32],
    pub port: u16,
    /// TITAN UDP and ESP: inner address of the end that gets the token, prefix length, and
    /// inner address of the end that made it. The two may not see the same outer addresses.
    pub inner: Option<([u8; 4], u8, [u8; 4])>,
}
const WG_PREFIX: &str = "titanwg1_";
/// The same for TITAN UDP and ESP, so that nobody pairs two different methods.
const IP_PREFIX: &str = "titanip1_";
impl WgToken {
    fn prefix(wireguard: bool) -> &'static str {
        if wireguard { WG_PREFIX } else { IP_PREFIX }
    }
    pub fn encode(&self, wireguard: bool) -> String {
        let mut b = [&self.private[..], &self.peer, &self.psk, &self.port.to_be_bytes()].concat();
        if let Some((own, prefix, peer)) = self.inner.filter(|_| !wireguard) {
            b.extend([&own[..], &[prefix], &peer].concat());
        }
        let sum = fingerprint(&b);
        b.extend(&sum[..4]);
        format!("{}{}", Self::prefix(wireguard), B64URL.encode(b))
    }
    pub fn decode(s: &str, wireguard: bool) -> Result<Self, String> {
        let bad = || "invalid pairing token, or one of another kind of tunnel".to_string();
        let b = B64URL.decode(s.trim().strip_prefix(Self::prefix(wireguard)).ok_or_else(bad)?).map_err(|_| bad())?;
        let n = b.len().saturating_sub(4);
        if !(n == 98 || n == 107 && !wireguard) || fingerprint(&b[..n])[..4] != b[n..] {
            return Err(bad());
        }
        let key = |i: usize| <[u8; 32]>::try_from(&b[i..i + 32]).map_err(|_| bad());
        let inner = (n == 107).then(|| ([b[98], b[99], b[100], b[101]], b[102], [b[103], b[104], b[105], b[106]]));
        Ok(Self { private: key(0)?, peer: key(32)?, psk: key(64)?, port: u16::from_be_bytes([b[96], b[97]]), inner })
    }
}
/// A new X25519 private key and its public key.
pub fn wg_keys() -> Result<([u8; 32], [u8; 32]), String> {
    let mut k = [0; 32];
    random(&mut k);
    Ok((k, wg_public(&k)?))
}
fn wg_public(private: &[u8; 32]) -> Result<[u8; 32], String> {
    use aws_lc_rs::agreement::{PrivateKey, X25519};
    let k = PrivateKey::from_private_key(&X25519, private).map_err(|_| "key generation failed")?;
    let p = k.compute_public_key().map_err(|_| "key generation failed")?;
    p.as_ref().try_into().map_err(|_| "key generation failed".into())
}

fn proof_input(exporter: &[u8; 32], client_fp: &[u8; 32]) -> Vec<u8> {
    [&b"titan-enroll-v1"[..], exporter, client_fp].concat()
}
/// Proof of token possession bound to this TLS session and client certificate,
/// so it cannot be replayed or relayed.
pub fn prove(secret: &[u8], exporter: &[u8; 32], client_fp: &[u8; 32]) -> String {
    let k = hmac::Key::new(hmac::HMAC_SHA256, secret);
    encode(hmac::sign(&k, &proof_input(exporter, client_fp)).as_ref())
}
pub fn check_proof(secret: &[u8], exporter: &[u8; 32], client_fp: &[u8; 32], proof: &str) -> bool {
    let k = hmac::Key::new(hmac::HMAC_SHA256, secret);
    decode(proof).is_ok_and(|p| hmac::verify(&k, &proof_input(exporter, client_fp), &p).is_ok())
}

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

macro_rules! tls13_only {
    () => {
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("TLS 1.2 is not supported".into()))
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    };
}

/// Client side: accept exactly one server certificate.
#[derive(Debug)]
struct Pinned(Arc<CryptoProvider>, [u8; 32]);
impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if fingerprint(cert) == self.1 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General("server identity does not match the pairing token".into()))
        }
    }
    tls13_only!();
}

/// Whether a client certificate with this fingerprint may go on.
pub type Known = Arc<dyn Fn(&[u8; 32]) -> bool + Send + Sync>;
/// Server side: require a client certificate and proof of its key. A certificate that
/// is not `known` ends the handshake before its signature is even checked. While a
/// pairing token is open every certificate may go on, because an enrolling peer is not
/// known yet; `reverse::server::authorize` decides about it, and again about all others.
struct Client(Arc<CryptoProvider>, Known);
impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Client")
    }
}
/// What the peer's TLS reports when it was refused this way.
pub const REFUSED: &str = "AccessDenied";
impl ClientCertVerifier for Client {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if self.1(&fingerprint(cert)) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::CertificateError::ApplicationVerificationFailure.into())
        }
    }
    tls13_only!();
}

type Pair = (Vec<CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>);
fn load(id: &Identity) -> Result<Pair, String> {
    Ok((vec![decode(&id.cert)?.into()], PrivatePkcs8KeyDer::from(decode(&id.key.0)?).into()))
}

pub fn server_tls(id: &Identity, alpn: &[u8], known: Known) -> Result<rustls::ServerConfig, String> {
    let e = |e: Error| format!("TLS setup failed: {e}");
    let (chain, key) = load(id)?;
    let p = provider();
    let mut c = rustls::ServerConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(e)?
        .with_client_cert_verifier(Arc::new(Client(p, known)))
        .with_single_cert(chain, key)
        .map_err(e)?;
    // Every link proves both identities with fresh keys; none is resumed from an older one.
    c.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    c.send_tls13_tickets = 0;
    c.alpn_protocols = vec![alpn.to_vec()];
    Ok(c)
}

pub fn client_tls(id: &Identity, server_fp: [u8; 32], alpn: &[u8]) -> Result<rustls::ClientConfig, String> {
    let e = |e: Error| format!("TLS setup failed: {e}");
    let (chain, key) = load(id)?;
    let p = provider();
    let mut c = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(e)?
        .dangerous() // "dangerous" API, but stricter than a CA: one exact cert
        .with_custom_certificate_verifier(Arc::new(Pinned(p, server_fp)))
        .with_client_auth_cert(chain, key)
        .map_err(e)?;
    c.resumption = rustls::client::Resumption::disabled();
    c.alpn_protocols = vec![alpn.to_vec()];
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_roundtrip_and_damage() {
        let t = Token { fingerprint: [7; 32], secret: [9; 32], ports: "443,8000-8010".into() };
        let s = t.encode();
        let d = Token::decode(&format!(" {s}\n")).unwrap();
        assert_eq!((d.fingerprint, d.secret, d.ports.as_str()), ([7; 32], [9; 32], "443,8000-8010"));
        // As issued by 0.1.0-alpha.1: no ports, so none will be allowed.
        let v1 = Token { ports: String::new(), ..t }.encode().replace(TOKEN_PREFIX, TOKEN_V1);
        assert_eq!(Token::decode(&v1).unwrap().ports, "");
        assert!(Token::decode(&s.replace(TOKEN_PREFIX, TOKEN_V1)).is_err());
        let bad = Token { fingerprint: [7; 32], secret: [9; 32], ports: "443;reboot".into() };
        assert!(Token::decode(&bad.encode()).is_err());
        let mut broken = s.clone().into_bytes();
        broken[20] = if broken[20] == b'A' { b'B' } else { b'A' };
        assert!(Token::decode(std::str::from_utf8(&broken).unwrap()).is_err());
        for x in ["", "titan1_", "titan1_AAAA", &s[..s.len() - 1]] {
            assert!(Token::decode(x).is_err());
        }
    }
    #[test]
    fn proof_is_bound_to_session_and_identity() {
        let p = prove(b"s", &[1; 32], &[2; 32]);
        assert!(check_proof(b"s", &[1; 32], &[2; 32], &p));
        assert!(!check_proof(b"s", &[3; 32], &[2; 32], &p));
        assert!(!check_proof(b"s", &[1; 32], &[3; 32], &p));
        assert!(!check_proof(b"x", &[1; 32], &[2; 32], &p));
        assert!(!check_proof(b"s", &[1; 32], &[2; 32], "%%"));
    }
    #[test]
    fn identities_load() {
        let id = generate_identity().unwrap();
        server_tls(&id, b"x", Arc::new(|_| true)).unwrap();
        client_tls(&id, [0; 32], b"x").unwrap();
    }

    use rustls::HandshakeKind;
    use tokio::io::AsyncReadExt;
    type Ends = (io::Result<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>>, io::Result<ServerSide>);
    type ServerSide = tokio_rustls::server::TlsStream<tokio::io::DuplexStream>;
    use std::io;
    async fn meet(c: &Arc<rustls::ClientConfig>, s: &Arc<rustls::ServerConfig>) -> Ends {
        let (a, b) = tokio::io::duplex(1 << 16);
        let name = ServerName::try_from("titan").unwrap();
        let (c, s) = (tokio_rustls::TlsConnector::from(c.clone()), tokio_rustls::TlsAcceptor::from(s.clone()));
        tokio::join!(c.connect(name, a), s.accept(b))
    }
    #[tokio::test]
    async fn every_link_is_a_full_mutual_handshake_with_the_strongest_choice() {
        let (srv, cli) = (generate_identity().unwrap(), generate_identity().unwrap());
        let (fp, own) = (fingerprint(&decode(&srv.cert).unwrap()), fingerprint(&decode(&cli.cert).unwrap()));
        let s = Arc::new(server_tls(&srv, b"x", Arc::new(move |f| *f == own)).unwrap());
        let c = Arc::new(client_tls(&cli, fp, b"x").unwrap());
        for _ in 0..3 {
            let (c, s) = meet(&c, &s).await;
            let (c, s) = (c.unwrap(), s.unwrap());
            let (c, s) = (c.get_ref().1, s.get_ref().1);
            assert_eq!(
                (c.handshake_kind(), s.handshake_kind()),
                (Some(HandshakeKind::Full), Some(HandshakeKind::Full))
            );
            assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
            assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), rustls::NamedGroup::X25519MLKEM768);
            assert_eq!(c.negotiated_cipher_suite().unwrap().suite(), rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
            assert_eq!(s.peer_certificates().map(|p| fingerprint(&p[0])), Some(own));
        }
        // Somebody else's certificate: the server ends the handshake and says why.
        let other = Arc::new(client_tls(&generate_identity().unwrap(), fp, b"x").unwrap());
        let (c, s) = meet(&other, &s).await;
        assert!(s.is_err());
        let e = c.unwrap().read_u8().await.unwrap_err().to_string();
        assert!(e.contains(REFUSED), "{e}");
        // A server that is not the pinned one.
        let wrong = Arc::new(client_tls(&cli, [1; 32], b"x").unwrap());
        assert!(meet(&wrong, &Arc::new(server_tls(&srv, b"x", Arc::new(|_| true)).unwrap())).await.0.is_err());
    }
    /// The public key is what OpenSSL gives for this private key.
    #[test]
    fn wireguard_keys() {
        let hex = |s: &str| -> [u8; 32] {
            let v: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect();
            v.try_into().unwrap()
        };
        let a = hex("77076d0a7318a57d3c16c17251b26645df4c2f92ebc0992ac177fba51db92c2a");
        assert_eq!(wg_public(&a).unwrap(), hex("f8a9535a2d2ff605e8e144d54f4ef5c62313a2055dbb21fddd3fd9c299eb015d"));
        let t = WgToken {
            private: a,
            peer: [2; 32],
            psk: [3; 32],
            port: 51820,
            inner: Some(([10, 0, 0, 2], 30, [10, 0, 0, 1])),
        };
        let s = t.encode(true);
        let u = WgToken::decode(&s, true).unwrap();
        assert!(u.inner.is_none() && WgToken::decode(&t.encode(false), false).unwrap().inner == t.inner);
        assert!(WgToken::decode(&s, false).is_err() && WgToken::decode(&t.encode(false), true).is_err());
        assert!(u.private == a && u.peer == [2; 32] && u.psk == [3; 32] && u.port == 51820);
        assert!(WgToken::decode(&s[..s.len() - 1], true).is_err() && WgToken::decode("titanwg1_AAAA", true).is_err());
    }
}
