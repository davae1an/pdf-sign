use cryptographic_message_syntax::Bytes;
use gcloud_sdk::{
  google::cloud::kms::{
    self,
    v1::{
      key_management_service_client::KeyManagementServiceClient, AsymmetricSignRequest,
      GetPublicKeyRequest,
    },
  },
  GoogleApi, GoogleAuthMiddleware,
};
use rsa::pkcs8::der::zeroize::Zeroizing;
use tokio::runtime::{self, Runtime};
use tonic::Request;
use x509_certificate::{
  algorithm::{self, EcdsaCurve},
  KeyInfoSigner, Sign, Signature, SignatureAlgorithm, Signer, X509CertificateError,
};

pub struct GCloudSigner {
  runtime: Runtime,
  client: GoogleApi<KeyManagementServiceClient<GoogleAuthMiddleware>>,
  key_path: String,
  key_algorithm: algorithm::KeyAlgorithm,
  signature_algorithm: SignatureAlgorithm,
}

impl GCloudSigner {
  pub fn new(key_path: String) -> Self {
    let runtime = runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .expect("Failed to create runtime");

    let client = runtime.block_on(async {
      GoogleApi::from_function(
        KeyManagementServiceClient::new,
        "https://cloudkms.googleapis.com",
        None,
      )
      .await
      .expect("Failed to create Google API client")
    });

    // Detect algorithms from KMS
    let (key_algorithm, signature_algorithm) = runtime
      .block_on(async { Self::detect_algorithms(&client, &key_path).await })
      .expect("Failed to detect key algorithms from KMS");

    Self {
      runtime,
      client,
      key_path,
      key_algorithm,
      signature_algorithm,
    }
  }

  async fn detect_algorithms(
    client: &GoogleApi<KeyManagementServiceClient<GoogleAuthMiddleware>>,
    key_path: &str,
  ) -> Result<(algorithm::KeyAlgorithm, SignatureAlgorithm), String> {
    let request = GetPublicKeyRequest {
      name: key_path.to_string(),
    };

    let response = client
      .get()
      .get_public_key(request)
      .await
      .map_err(|e| format!("Failed to get public key from KMS: {}", e))?;

    let kms_algorithm = response.into_inner().algorithm;

    match kms_algorithm {
      // RSA algorithms
      1 | 2 | 3 | 15 | 16 | 17 => Ok((algorithm::KeyAlgorithm::Rsa, SignatureAlgorithm::RsaSha256)),
      5 | 18 => Ok((algorithm::KeyAlgorithm::Rsa, SignatureAlgorithm::RsaSha512)),

      // ECDSA algorithms
      12 => Ok((
        algorithm::KeyAlgorithm::Ecdsa(EcdsaCurve::Secp256r1),
        SignatureAlgorithm::EcdsaSha256,
      )),
      13 => Ok((
        algorithm::KeyAlgorithm::Ecdsa(EcdsaCurve::Secp384r1),
        SignatureAlgorithm::EcdsaSha384,
      )),

      _ => Err(format!("Unsupported KMS algorithm: {}", kms_algorithm)),
    }
  }
}

impl KeyInfoSigner for GCloudSigner {}

impl Sign for GCloudSigner {
  fn sign(&self, message: &[u8]) -> Result<(Vec<u8>, SignatureAlgorithm), X509CertificateError> {
    let signature = self.try_sign(message)?;
    let algorithm = self.signature_algorithm()?;
    Ok((signature.into(), algorithm))
  }

  fn key_algorithm(&self) -> Option<x509_certificate::KeyAlgorithm> {
    Some(self.key_algorithm)
  }

  fn signature_algorithm(&self) -> Result<SignatureAlgorithm, X509CertificateError> {
    Ok(self.signature_algorithm)
  }

  fn private_key_data(&self) -> Option<Zeroizing<Vec<u8>>> {
    None
  }

  fn public_key_data(&self) -> Bytes {
    Bytes::new()
  }

  fn rsa_primes(
    &self,
  ) -> Result<Option<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)>, X509CertificateError> {
    Ok(None)
  }
}

impl Signer<Signature> for GCloudSigner {
  fn try_sign(&self, msg: &[u8]) -> Result<Signature, signature::Error> {
    // Use existing sha256 crate - returns hex string
    let digest_hex = sha256::digest(msg);

    // Convert hex string to bytes
    let digest_bytes = hex::decode(digest_hex).map_err(|_| signature::Error::new())?;

    let request = AsymmetricSignRequest {
      name: self.key_path.clone(),
      digest: Some(kms::v1::Digest {
        digest: Some(kms::v1::digest::Digest::Sha256(
          digest_bytes, // ✅ Works perfectly
        )),
      }),
      ..Default::default()
    };

    let mut request = Request::new(request);

    request.metadata_mut().insert(
      "x-goog-request-params",
      format!("name={}", self.key_path.clone()).parse().unwrap(),
    );

    let result = self.runtime.block_on(async {
      self
        .client
        .get()
        .asymmetric_sign(request)
        .await
        .map_err(|err| signature::Error::from_source(err))
    })?;

    let signature = result.into_inner().signature;

    Ok(Signature::from(signature))
  }
}
