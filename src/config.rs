use std::env;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;

use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{
    WebPkiSupportedAlgorithms, ring, verify_tls12_signature, verify_tls13_signature,
};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};

const BRIDGE_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const DEFAULT_PORT: u16 = 1143;
const MAX_PEM_BYTES: u64 = 64 * 1024;
const MAX_CREDENTIAL_BYTES: usize = 1024;

pub struct BridgeEndpoint {
    pub address: SocketAddrV4,
    pub tls: TlsConnector,
}

impl BridgeEndpoint {
    pub fn from_env() -> Result<Self, String> {
        let port = match env::var("PROTONMAIL_BRIDGE_PORT") {
            Ok(value) => value
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or("PROTONMAIL_BRIDGE_PORT must be an integer between 1 and 65535")?,
            Err(env::VarError::NotPresent) => DEFAULT_PORT,
            Err(env::VarError::NotUnicode(_)) => {
                return Err("PROTONMAIL_BRIDGE_PORT is not a valid port".to_owned());
            }
        };
        let path = env::var_os("PROTONMAIL_BRIDGE_CERT")
            .ok_or("Set PROTONMAIL_BRIDGE_CERT to the exported Bridge certificate PEM")?;
        let mut pem = Vec::new();
        File::open(path)
            .and_then(|file| file.take(MAX_PEM_BYTES + 1).read_to_end(&mut pem))
            .map_err(|_| "Could not read PROTONMAIL_BRIDGE_CERT")?;
        if pem.len() as u64 > MAX_PEM_BYTES {
            return Err("PROTONMAIL_BRIDGE_CERT exceeds 64 KiB".to_owned());
        }
        let mut certificates = CertificateDer::pem_slice_iter(&pem);
        let certificate = certificates
            .next()
            .and_then(Result::ok)
            .ok_or("PROTONMAIL_BRIDGE_CERT must contain one PEM certificate")?;
        if certificates.next().is_some() {
            return Err("PROTONMAIL_BRIDGE_CERT must contain one PEM certificate".to_owned());
        }

        let provider = ring::default_provider();
        let verifier = BridgeCertificate {
            certificate,
            algorithms: provider.signature_verification_algorithms,
        };
        let tls = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|_| "Could not configure Bridge TLS")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(Self {
            address: SocketAddrV4::new(BRIDGE_IP, port),
            tls: TlsConnector::from(Arc::new(tls)),
        })
    }
}

pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl Credentials {
    pub fn from_env() -> Result<Self, String> {
        Ok(Self {
            username: credential("PROTONMAIL_BRIDGE_USERNAME")?,
            password: credential("PROTONMAIL_BRIDGE_PASSWORD")?,
        })
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("Credentials").finish_non_exhaustive()
    }
}

fn credential(name: &str) -> Result<String, String> {
    let value = env::var(name).map_err(|_| format!("Set {name} from Bridge's IMAP settings"))?;
    if value.is_empty() || value.len() > MAX_CREDENTIAL_BYTES || value.chars().any(char::is_control)
    {
        return Err(format!(
            "{name} has an invalid length or contains a control character"
        ));
    }
    Ok(value)
}

// Bridge uses its exported self-signed certificate as the leaf. Authenticate
// its exact DER and retain rustls's TLS handshake signature verification.
#[derive(Debug)]
struct BridgeCertificate {
    certificate: CertificateDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for BridgeCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if *server_name != ServerName::IpAddress(BRIDGE_IP.into())
            || end_entity.as_ref() != self.certificate.as_ref()
        {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_debug_redacts_both_fields() {
        let credentials = Credentials {
            username: "sentinel-bridge-user".to_owned(),
            password: "sentinel-bridge-password".to_owned(),
        };
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("sentinel-bridge"));
    }
}
