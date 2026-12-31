// SPDX-License-Identifier: AGPL-3.0-or-later
//! TLS 1.3 with Ed25519 raw public keys (RFC 7250). Trust comes from the
//! enrolled roster AND the configured routes, never DNS or the public PKI.
use super::{Error, Link, Result, SigningKey, VerifyingKey};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use rustls::{
    ClientConfig, ClientConnection, Connection, DigitallySignedStruct, DistinguishedName,
    Error as TlsError, ServerConfig, ServerConnection, SignatureScheme,
    client::{
        AlwaysResolvesClientRawPublicKeys, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{ring, verify_tls13_signature_with_raw_key},
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime, alg_id},
    server::{
        AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::{CertifiedKey, public_key_to_spki},
    version::TLS13,
};
use std::{
    io::{ErrorKind, Read, Write},
    sync::Arc,
    time::Duration,
};

const REJOIN: &[u8] = b"kitsunebi-kns1-catalog1";
const ALPN: &[u8] = b"kitsunebi-kns1";
fn spki(key: &VerifyingKey) -> SubjectPublicKeyInfoDer<'static> {
    public_key_to_spki(&alg_id::ED25519, key.as_bytes())
}

pub(super) fn identity(secret: &SigningKey) -> Result<Arc<CertifiedKey>> {
    let der = secret.to_pkcs8_der().map_err(|_| Error::Invalid)?;
    let signer = ring::sign::any_eddsa_type(&der.as_bytes().into()).map_err(|_| Error::Invalid)?;
    let public = spki(&secret.verifying_key());
    if signer.public_key().as_ref() != Some(&public) {
        return Err(Error::Integrity);
    }
    Ok(Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(public.as_ref().to_vec())],
        signer,
    )))
}

#[derive(Debug)]
struct Pins(Vec<SubjectPublicKeyInfoDer<'static>>);
impl Pins {
    fn check(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
    ) -> std::result::Result<(), TlsError> {
        if !chain.is_empty() || !self.0.iter().any(|k| k.as_ref() == cert.as_ref()) {
            return Err(TlsError::General("unregistered swarm key".into()));
        }
        Ok(())
    }
}
type Verified = std::result::Result<HandshakeSignatureValid, TlsError>;
macro_rules! signatures {
    () => {
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Verified {
            Err(TlsError::General("TLS 1.3 required".into()))
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            sig: &DigitallySignedStruct,
        ) -> Verified {
            if sig.scheme != SignatureScheme::ED25519 {
                return Err(TlsError::General("Ed25519 required".into()));
            }
            verify_tls13_signature_with_raw_key(
                message,
                &SubjectPublicKeyInfoDer::from(cert.as_ref()),
                sig,
                &ring::default_provider().signature_verification_algorithms,
            )
        }
    };
}
impl ServerCertVerifier for Pins {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        self.check(end, chain)?;
        Ok(ServerCertVerified::assertion())
    }
    signatures!();
}
impl ClientCertVerifier for Pins {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn verify_client_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        self.check(end, chain)?;
        Ok(ClientCertVerified::assertion())
    }
    signatures!();
}

pub(super) fn connection<'a>(
    local: Arc<CertifiedKey>,
    allowed: impl Iterator<Item = &'a VerifyingKey>,
    outbound: bool,
    reconcile: bool,
) -> Result<Connection> {
    let protocols = if reconcile {
        vec![REJOIN.to_vec(), ALPN.to_vec()]
    } else {
        vec![ALPN.to_vec()]
    };
    let pins = Arc::new(Pins(allowed.map(spki).collect()));
    if pins.0.is_empty() || (outbound && pins.0.len() != 1) {
        return Err(Error::Invalid);
    }
    let provider = Arc::new(ring::default_provider());
    let mut conn: Connection = if outbound {
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| Error::Invalid)?
            .dangerous()
            .with_custom_certificate_verifier(pins)
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(local)));
        cfg.enable_sni = false;
        cfg.alpn_protocols = protocols;
        cfg.resumption = Resumption::disabled();
        let name = ServerName::try_from("swarm.invalid").map_err(|_| Error::Invalid)?;
        ClientConnection::new(Arc::new(cfg), name)
            .map_err(|_| Error::Invalid)?
            .into()
    } else {
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| Error::Invalid)?
            .with_client_cert_verifier(pins)
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(local)));
        cfg.alpn_protocols = protocols;
        cfg.send_tls13_tickets = 0;
        cfg.session_storage = Arc::new(NoServerSessionStorage {});
        ServerConnection::new(Arc::new(cfg))
            .map_err(|_| Error::Invalid)?
            .into()
    };
    conn.set_buffer_limit(Some(64 * 1024));
    Ok(conn)
}

impl Link<'_> {
    // Keep cancellation, the absolute exchange deadline and wire-byte budget
    // active during every handshake flight, including partial records.
    fn flush_tls(&mut self) -> Result<()> {
        let mut buf = Vec::new();
        while self.tls.as_ref().is_some_and(|c| c.wants_write()) {
            buf.clear();
            if self.tls.as_mut().unwrap().write_tls(&mut buf)? == 0 {
                return Err(Error::Transport);
            }
            self.send_wire(&buf)?;
        }
        Ok(())
    }
    fn packet(&mut self) -> Result<()> {
        loop {
            let t = self.wait()?;
            self.stream
                .set_read_timeout(Some(t.min(Duration::from_millis(200))))?;
            let conn = self.tls.as_mut().ok_or(Error::Invalid)?;
            match conn.read_tls(&mut (&self.stream).take(8192)) {
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
                Ok(0) => return Err(Error::Transport),
                Ok(n) => {
                    self.total += n as u64;
                    self.stats.received += n as u64;
                }
            }
            conn.process_new_packets().map_err(|_| Error::Integrity)?;
            return self.flush_tls();
        }
    }
    pub(super) fn reconciles(&self) -> bool {
        self.tls
            .as_ref()
            .is_some_and(|conn| conn.alpn_protocol() == Some(REJOIN))
    }
    pub(super) fn handshake(&mut self) -> Result<Vec<u8>> {
        if self.tls.is_none() {
            return Ok(vec![]);
        }
        self.flush_tls()?;
        while self.tls.as_ref().unwrap().is_handshaking() {
            self.packet()?;
        }
        let conn = self.tls.as_ref().unwrap();
        if !matches!(conn.alpn_protocol(), Some(ALPN | REJOIN))
            || conn.peer_certificates().is_none()
        {
            return Err(Error::Integrity);
        }
        let binding = conn
            .export_keying_material([0; 32], b"EXPORTER-Kitsunebi-KNS1-v1", None)
            .map_err(|_| Error::Integrity)?;
        Ok(binding.to_vec())
    }
    pub(super) fn finish_tls(&mut self) -> Result<()> {
        let Some(conn) = self.tls.as_mut() else {
            return Ok(());
        };
        conn.send_close_notify();
        self.flush_tls()?;
        // Require an authenticated close after the last signed acknowledgement.
        loop {
            match self.tls.as_mut().unwrap().reader().read(&mut [0; 1]) {
                Ok(0) => return Ok(()),
                Ok(_) => return Err(Error::Integrity),
                Err(e) if e.kind() == ErrorKind::WouldBlock => self.packet()?,
                Err(e) => return Err(e.into()),
            }
        }
    }
    pub(super) fn matches_identity(&self, key: &VerifyingKey) -> bool {
        self.tls.as_ref().is_none_or(|c| {
            c.peer_certificates()
                .is_some_and(|certs| matches!(certs,[cert] if cert.as_ref()==spki(key).as_ref()))
        })
    }
    pub(super) fn send(&mut self, b: &[u8]) -> Result<()> {
        if self.tls.is_none() {
            return self.send_wire(b);
        }
        for part in b.chunks(8192) {
            self.tls.as_mut().unwrap().writer().write_all(part)?;
            self.flush_tls()?;
        }
        Ok(())
    }
    pub(super) fn recv(&mut self, mut b: &mut [u8]) -> Result<()> {
        if self.tls.is_none() {
            return self.recv_wire(b);
        }
        while !b.is_empty() {
            self.wait()?;
            match self.tls.as_mut().unwrap().reader().read(b) {
                Ok(0) => return Err(Error::Transport),
                Ok(n) => b = &mut b[n..],
                Err(e) if e.kind() == ErrorKind::WouldBlock => self.packet()?,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portable::recovery::placement::distributed::gossip::tcp::Stats;
    use std::{
        net::{TcpListener, TcpStream},
        thread,
        time::Instant,
    };

    fn endpoints() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (a, listener.accept().unwrap().0)
    }
    fn talk(socket: TcpStream, outbound: bool, own: u8, expected: u8) -> Result<Vec<u8>> {
        talk_version(socket, outbound, own, expected, true, true)
    }
    fn talk_version(
        socket: TcpStream,
        outbound: bool,
        own: u8,
        expected: u8,
        offer: bool,
        negotiated: bool,
    ) -> Result<Vec<u8>> {
        let secret = SigningKey::from_bytes(&[own; 32]);
        let key = SigningKey::from_bytes(&[expected; 32]).verifying_key();
        let tls = connection(identity(&secret)?, [&key].into_iter(), outbound, offer)?;
        let start = Instant::now();
        let mut stats = Stats::default();
        let mut link = Link {
            stream: socket,
            tls: Some(tls),
            start,
            end: start + Duration::from_secs(3),
            total: 0,
            rate: 1_000_000,
            stats: &mut stats,
            cancel: &mut || false,
        };
        let binding = link.handshake()?;
        assert_eq!(link.reconciles(), negotiated);
        assert!(link.matches_identity(&key));
        assert!(!link.matches_identity(&secret.verifying_key()));
        let mut remote = [0; 4];
        link.send(b"KNS1")?;
        link.recv(&mut remote)?;
        assert_eq!(&remote, b"KNS1");
        Ok(binding)
    }
    fn pair(client_pin: u8, server_pin: u8) -> (Result<Vec<u8>>, Result<Vec<u8>>) {
        let (a, b) = endpoints();
        let server = thread::spawn(move || talk(b, false, 2, server_pin));
        (talk(a, true, 1, client_pin), server.join().unwrap())
    }
    #[test]
    fn both_keys_and_fresh_channel_binding() {
        let (a, b) = pair(2, 1);
        let first = a.unwrap();
        assert_eq!(first, b.unwrap());
        assert_eq!(first.len(), 32);
        assert_ne!(first, pair(2, 1).0.unwrap());
        for (client_pin, server_pin) in [(3, 1), (2, 3)] {
            let (a, b) = pair(client_pin, server_pin);
            assert!(a.is_err() && b.is_err());
        }
    }
    #[test]
    fn catalog_falls_back_to_original_tls_in_either_direction() {
        for upgraded in [true, false] {
            let (a, b) = endpoints();
            let server = thread::spawn(move || talk_version(b, false, 2, 1, upgraded, false));
            assert_eq!(
                talk_version(a, true, 1, 2, !upgraded, false).unwrap(),
                server.join().unwrap().unwrap()
            );
        }
    }
    #[test]
    fn legacy_peer_cannot_negotiate_cleartext() {
        for outbound in [true, false] {
            let (tls, mut legacy) = endpoints();
            let peer = thread::spawn(move || talk(tls, outbound, 1, 2));
            let mut hello = [0; 68];
            hello[..4].copy_from_slice(b"KNS1");
            legacy.write_all(&hello).unwrap();
            legacy
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let mut wire = Vec::new();
            if let Err(e) = legacy.read_to_end(&mut wire) {
                assert_eq!(e.kind(), ErrorKind::ConnectionReset);
            }
            assert!(peer.join().unwrap().is_err());
            assert!(!wire.windows(4).any(|s| s == b"KNS1"));
            assert!(
                !wire
                    .windows(32)
                    .any(|s| s == SigningKey::from_bytes(&[1; 32]).verifying_key().as_bytes())
            );
        }
    }
}
