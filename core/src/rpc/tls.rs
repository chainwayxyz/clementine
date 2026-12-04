//! Mutual TLS in which each side authenticates as its actor key instead of a CA-issued certificate.
//!
//! This follows the libp2p TLS handshake (<https://github.com/libp2p/specs/blob/master/tls/tls.md>)
//! with a BIP340 signature by the actor key in place of the libp2p identity signature. Each
//! process presents a self-signed certificate for a fresh in-memory P-256 key, and a URI subject
//! alternative name `clementine:<x-only key hex>:<signature hex>` binds that certificate key to
//! the actor key. The signature covers `sha256(BINDING_DOMAIN || SubjectPublicKeyInfo DER)`.
//!
//! A peer is authenticated as the key in its binding when the binding signature verifies and the
//! TLS 1.3 handshake is signed by the bound certificate key. The certificate's own signature,
//! issuer and validity dates prove nothing here, so they are not checked. Servers accept only the
//! client keys that [`server_config`]'s `admit` accepts, and clients only a [`TrustedServer`].

use std::fmt;
use std::io;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::{schnorr::Signature, Keypair, Message};
use bitcoin::XOnlyPublicKey;
use clementine_errors::BridgeError;
use clementine_primitives::SECP;
use eyre::WrapErr;
use futures::{Stream, StreamExt};
use hyper_util::rt::TokioIo;
use rcgen::PublicKeyData;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, CommonState, DigitallySignedStruct, DistinguishedName,
    OtherError, PeerMisbehaved, ServerConfig, SignatureScheme,
};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::{server::TlsStream, TlsAcceptor, TlsConnector};
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint, Uri};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::Certificate;

use super::ACCEPT_RETRY_DELAY;

/// Must differ from every other domain the actor key signs under.
const BINDING_DOMAIN: &[u8] = b"clementine/tls-key-binding/v1";
const BINDING_URI_PREFIX: &str = "clementine:";
/// Every certificate key is P-256, so no other handshake signature is accepted.
const HANDSHAKE_SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;
/// How long a peer may take to complete the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Each pending handshake holds a file descriptor and TLS buffers, whoever the peer is.
const MAX_PENDING_HANDSHAKES: usize = 256;

/// Why a certificate does not authenticate an actor key.
#[derive(Debug, thiserror::Error)]
#[error("invalid TLS key binding: {0}")]
pub struct BindingError(&'static str);

fn binding_message(spki_der: &[u8]) -> Message {
    let mut engine = sha256::Hash::engine();
    engine.input(BINDING_DOMAIN);
    engine.input(spki_der);
    Message::from_digest(sha256::Hash::from_engine(engine).to_byte_array())
}

/// Creates a certificate for a fresh TLS key and binds it to `actor_key`.
fn bound_certificate(
    actor_key: &Keypair,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), BridgeError> {
    let tls_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .wrap_err("Failed to generate a TLS key")?;
    let signature = SECP.sign_schnorr(
        &binding_message(&tls_key.subject_public_key_info()),
        actor_key,
    );
    let binding = format!(
        "{BINDING_URI_PREFIX}{}:{signature}",
        actor_key.x_only_public_key().0
    );

    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![rcgen::SanType::URI(
        binding
            .try_into()
            .wrap_err("Failed to encode the TLS key binding")?,
    )];
    let certificate = params
        .self_signed(&tls_key)
        .wrap_err("Failed to create the TLS certificate")?;

    Ok((
        certificate.der().clone(),
        PrivatePkcs8KeyDer::from(tls_key.serialize_der()).into(),
    ))
}

/// Returns a certificate's DER-encoded public key and the actor key its binding names.
fn parse_certificate(
    certificate: &CertificateDer<'_>,
) -> Result<(Vec<u8>, XOnlyPublicKey, Signature), BindingError> {
    let certificate =
        Certificate::from_der(certificate).map_err(|_| BindingError("malformed certificate"))?;
    let tbs = certificate.tbs_certificate();
    let spki = tbs
        .subject_public_key_info()
        .to_der()
        .map_err(|_| BindingError("malformed public key"))?;

    let (_, names) = tbs
        .get_extension::<SubjectAltName>()
        .map_err(|_| BindingError("malformed subject alternative names"))?
        .ok_or(BindingError("no subject alternative names"))?;
    let mut bindings = names.0.iter().filter_map(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => {
            uri.as_str().strip_prefix(BINDING_URI_PREFIX)
        }
        _ => None,
    });
    let binding = bindings.next().ok_or(BindingError("no binding"))?;
    if bindings.next().is_some() {
        return Err(BindingError("more than one binding"));
    }

    let (xonly_pk, signature) = binding
        .split_once(':')
        .ok_or(BindingError("malformed binding"))?;
    let xonly_pk =
        XOnlyPublicKey::from_str(xonly_pk).map_err(|_| BindingError("malformed actor key"))?;
    let signature =
        Signature::from_str(signature).map_err(|_| BindingError("malformed signature"))?;
    Ok((spki, xonly_pk, signature))
}

/// Returns the actor key a certificate binds, after verifying the binding signature.
fn verified_xonly_pk(certificate: &CertificateDer<'_>) -> Result<XOnlyPublicKey, BindingError> {
    let (spki, xonly_pk, signature) = parse_certificate(certificate)?;
    SECP.verify_schnorr(&signature, &binding_message(&spki), &xonly_pk)
        .map_err(|_| BindingError("signature does not verify"))?;
    Ok(xonly_pk)
}

/// Returns the actor key a peer's certificate binds, without verifying the binding again. Use it
/// only on certificates from a completed handshake, which the verifiers here already checked.
pub fn peer_xonly_pk(certificate: &CertificateDer<'_>) -> Result<XOnlyPublicKey, BindingError> {
    parse_certificate(certificate).map(|(_, xonly_pk, _)| xonly_pk)
}

/// Returns the actor key the peer's certificate binds on a connection whose handshake completed.
pub fn connected_peer_xonly_pk(connection: &CommonState) -> Result<XOnlyPublicKey, BindingError> {
    let certificate = connection
        .peer_certificates()
        .and_then(<[_]>::first)
        .ok_or(BindingError("no peer certificate"))?;
    peer_xonly_pk(certificate)
}

fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Accepts exactly one certificate with a valid key binding, and TLS 1.3 handshakes signed by
/// its certificate key.
#[derive(Debug)]
struct BindingVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl BindingVerifier {
    fn new(provider: &CryptoProvider) -> Self {
        Self {
            algorithms: provider.signature_verification_algorithms,
        }
    }

    /// Returns the actor key the certificate authenticates.
    fn verify_certificate(
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<XOnlyPublicKey, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(invalid_certificate(BindingError(
                "expected exactly one certificate",
            )));
        }
        verified_xonly_pk(end_entity).map_err(invalid_certificate)
    }

    fn verify_handshake_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != HANDSHAKE_SCHEME {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        // Verify with the key the binding covers, rather than letting a second parser pick it.
        let (spki, _, _) = parse_certificate(certificate).map_err(invalid_certificate)?;
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki),
            dss,
            &self.algorithms,
        )
    }
}

fn invalid_certificate(error: BindingError) -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(error))))
}

impl ServerCertVerifier for BindingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Self::verify_certificate(end_entity, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_handshake_signature(message, certificate, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![HANDSHAKE_SCHEME]
    }
}

/// Accepts clients like [`BindingVerifier`] does, and only if `admit` accepts their key.
struct ClientVerifier {
    binding: BindingVerifier,
    admit: Box<dyn Fn(&XOnlyPublicKey) -> bool + Send + Sync>,
}

impl fmt::Debug for ClientVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientVerifier")
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl ClientCertVerifier for ClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let key = BindingVerifier::verify_certificate(end_entity, intermediates)?;
        if !(self.admit)(&key) {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.binding
            .verify_handshake_signature(message, certificate, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![HANDSHAKE_SCHEME]
    }
}

/// Builds the TLS config of a server that authenticates as `actor_key`. Every client must
/// authenticate as a key that `admit` accepts, or its handshake fails.
pub fn server_config(
    actor_key: &Keypair,
    admit: impl Fn(&XOnlyPublicKey) -> bool + Send + Sync + 'static,
) -> Result<Arc<ServerConfig>, BridgeError> {
    let provider = crypto_provider();
    let (certificate, key) = bound_certificate(actor_key)?;
    let verifier = ClientVerifier {
        binding: BindingVerifier::new(&provider),
        admit: Box::new(admit),
    };
    let mut config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .wrap_err("Failed to configure TLS 1.3")?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(vec![certificate], key)
        .wrap_err("Failed to configure the TLS certificate")?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(config))
}

/// Builds the TLS config of a client that authenticates as `actor_key`.
pub fn client_config(actor_key: &Keypair) -> Result<Arc<ClientConfig>, BridgeError> {
    let provider = crypto_provider();
    let (certificate, key) = bound_certificate(actor_key)?;
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .wrap_err("Failed to configure TLS 1.3")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(BindingVerifier::new(&provider)))
        .with_client_auth_cert(vec![certificate], key)
        .wrap_err("Failed to configure the TLS certificate")?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(config))
}

/// Completes the TLS handshakes of accepted TCP connections concurrently, so a slow or silent
/// peer delays only itself. At most [`MAX_PENDING_HANDSHAKES`] run at once; later connections
/// wait in the listen backlog. Failed handshakes are dropped. TCP accept errors are logged and
/// retried after [`ACCEPT_RETRY_DELAY`].
pub fn incoming(
    tcp: TcpIncoming,
    config: Arc<ServerConfig>,
) -> impl Stream<Item = io::Result<TlsStream<TcpStream>>> {
    let acceptor = TlsAcceptor::from(config);
    futures::stream::unfold((tcp, JoinSet::new()), move |(mut tcp, mut handshakes)| {
        let acceptor = acceptor.clone();
        async move {
            loop {
                tokio::select! {
                    accepted = tcp.next(), if handshakes.len() < MAX_PENDING_HANDSHAKES => match accepted? {
                        Ok(stream) => {
                            let remote_addr = stream.peer_addr().ok();
                            let handshake = acceptor.accept(stream);
                            handshakes.spawn(async move {
                                tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
                                    .await
                                    .unwrap_or_else(|elapsed| Err(elapsed.into()))
                                    .inspect_err(|e| {
                                        tracing::debug!(?remote_addr, "TLS handshake failed: {e}")
                                    })
                            });
                        }
                        Err(e) => {
                            tracing::warn!("Failed to accept a gRPC connection: {e}");
                            tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                        }
                    },
                    Some(handshake) = handshakes.join_next() => match handshake {
                        Ok(Ok(stream)) => return Some((Ok(stream), (tcp, handshakes))),
                        Ok(Err(_)) => {}
                        Err(e) => tracing::debug!("TLS handshake task failed: {e}"),
                    },
                }
            }
        }
    })
}

/// The servers a client accepts.
#[derive(Clone)]
pub enum TrustedServer {
    /// Only this key, such as a configured entity's or the caller's own.
    Key(XOnlyPublicKey),
    /// Any key. The connection is still encrypted, but anyone on the network path can pose as
    /// the server.
    Any,
}

impl TrustedServer {
    fn check(&self, key: XOnlyPublicKey) -> Result<(), BridgeError> {
        let trusted = match self {
            TrustedServer::Key(expected) => key == *expected,
            TrustedServer::Any => true,
        };
        if !trusted {
            return Err(eyre::eyre!("Server key {key} is not trusted").into());
        }
        Ok(())
    }
}

/// Opens a lazy channel to `endpoint` over TLS with `config`, accepting only a `trusted` server.
pub fn connect_lazy(
    endpoint: Endpoint,
    config: Arc<ClientConfig>,
    trusted: TrustedServer,
) -> Channel {
    let connector = TlsConnector::from(config);
    endpoint.connect_with_connector_lazy(tower::service_fn(move |uri: Uri| {
        let connector = connector.clone();
        let trusted = trusted.clone();
        async move {
            let host = uri.host().ok_or("endpoint has no host")?;
            // `get_client` rewrites every scheme to `http`, but every connection is TLS.
            let port = uri.port_u16().unwrap_or(443);
            let host = host.trim_start_matches('[').trim_end_matches(']');

            let tcp = TcpStream::connect((host, port)).await?;
            tcp.set_nodelay(true)?;
            let tls = connector
                .connect(ServerName::try_from(host.to_owned())?, tcp)
                .await?;

            trusted.check(connected_peer_xonly_pk(tls.get_ref().1)?)?;

            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(TokioIo::new(tls))
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::SecretKey;
    use rand::thread_rng;

    fn random_keypair() -> Keypair {
        Keypair::from_secret_key(&SECP, &SecretKey::new(&mut thread_rng()))
    }

    #[test]
    fn certificate_proves_its_actor_key() {
        let actor_key = random_keypair();
        let (certificate, _) = bound_certificate(&actor_key).unwrap();
        assert_eq!(
            verified_xonly_pk(&certificate).unwrap(),
            actor_key.x_only_public_key().0
        );
    }

    #[test]
    fn binding_does_not_transfer_to_another_certificate_key() {
        let (certificate, _) = bound_certificate(&random_keypair()).unwrap();
        let (_, xonly_pk, signature) = parse_certificate(&certificate).unwrap();

        let tls_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            format!("{BINDING_URI_PREFIX}{xonly_pk}:{signature}")
                .try_into()
                .unwrap(),
        )];
        let replayed = params.self_signed(&tls_key).unwrap();

        assert!(verified_xonly_pk(replayed.der()).is_err());
    }
}
