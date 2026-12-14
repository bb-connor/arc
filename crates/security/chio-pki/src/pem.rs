//! PEM encoding of DER. Written here so that a private key is encoded into one
//! buffer that is wiped on drop, with no temporary copy left in a library.

use zeroize::Zeroizing;

const LINE_LENGTH: usize = 64;

/// The PEM form of a certificate.
pub(crate) fn certificate(der: &[u8]) -> String {
    let mut out = String::with_capacity(encoded_length("CERTIFICATE", der.len()));
    encode_into(&mut out, "CERTIFICATE", der);
    out
}

/// The PEM form of a PKCS#8 private key, in a buffer that is wiped on drop.
///
/// The buffer is allocated at its final size, so it never reallocates and
/// leaves no partial copy behind.
pub(crate) fn private_key(pkcs8_der: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(encoded_length(
        "PRIVATE KEY",
        pkcs8_der.len(),
    )));
    encode_into(&mut out, "PRIVATE KEY", pkcs8_der);
    out
}

fn encoded_length(label: &str, der_length: usize) -> usize {
    let body = der_length.div_ceil(3).saturating_mul(4);
    let lines = body.div_ceil(LINE_LENGTH);
    // "-----BEGIN " + label + "-----\n" and "-----END " + label + "-----\n".
    let armour = 11 + label.len() + 6 + 9 + label.len() + 6;
    body.saturating_add(lines).saturating_add(armour)
}

fn encode_into(out: &mut String, label: &str, der: &[u8]) {
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    let mut column = 0;
    for chunk in der.chunks(3) {
        let (first, second, third, present) = match *chunk {
            [a] => (a, 0, 0, 1),
            [a, b] => (a, b, 0, 2),
            [a, b, c] => (a, b, c, 3),
            _ => continue,
        };
        let sextets = [
            first >> 2,
            ((first & 0x03) << 4) | (second >> 4),
            ((second & 0x0f) << 2) | (third >> 6),
            third & 0x3f,
        ];
        for (position, sextet) in sextets.into_iter().enumerate() {
            if position <= present {
                out.push(char::from(symbol(sextet)));
            } else {
                out.push('=');
            }
            column += 1;
            if column == LINE_LENGTH {
                out.push('\n');
                column = 0;
            }
        }
    }
    if column != 0 {
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
}

/// The standard base64 symbol for a value below 64, computed without a branch
/// or a table lookup on the value, so key bytes do not steer timing.
fn symbol(sextet: u8) -> u8 {
    let value = i16::from(sextet);
    let mut shift: i16 = 0x41;
    shift += ((25 - value) >> 8) & 6;
    shift -= ((51 - value) >> 8) & 75;
    shift -= ((61 - value) >> 8) & 15;
    shift += ((62 - value) >> 8) & 3;
    let [low, _] = (value + shift).to_le_bytes();
    low
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_87};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    use super::{certificate, encoded_length, private_key};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn every_length_round_trips_and_fills_its_buffer_exactly() -> TestResult {
        for length in 0..=200_u8 {
            let der: Vec<u8> = (0..length).map(|byte| byte.wrapping_mul(37)).collect();
            let encoded = certificate(&der);
            assert_eq!(encoded.len(), encoded_length("CERTIFICATE", der.len()));
            if der.is_empty() {
                assert_eq!(
                    encoded,
                    "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"
                );
                continue;
            }
            let decoded = CertificateDer::from_pem_slice(encoded.as_bytes())?;
            assert_eq!(decoded.as_ref(), der.as_slice(), "length {length}");
            assert!(encoded.lines().all(|line| line.len() <= 64));
        }
        Ok(())
    }

    #[test]
    fn every_symbol_is_the_standard_alphabet() {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (value, expected) in (0_u8..64).zip(alphabet.iter()) {
            assert_eq!(super::symbol(value), *expected, "sextet {value}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn output_matches_rcgen() -> TestResult {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
        assert_eq!(*private_key(key.serialized_der()), key.serialize_pem());
        let issued = CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
        assert_eq!(certificate(issued.der()), issued.pem());
        Ok(())
    }
}
