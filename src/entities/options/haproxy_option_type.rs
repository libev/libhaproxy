/*
 * Copyright 2026 Ada Morgan, John Regan and the libev-haproxy contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/// The registered types an option can have regarding the PROXY protocol 1.5 spec.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HaproxyOptionType {
    /// The application protocol chosen with ALPN.
    Alpn = 0x01,
    /// The host name the client sent with SNI, in UTF-8.
    Authority = 0x02,
    /// The CRC32C checksum of the header. The encoder fills it in and the decoder checks it.
    Crc32c = 0x03,
    /// Ignored, for example to align the following options.
    Noop = 0x04,
    /// An ID of the connection, up to 128 bytes.
    UniqueId = 0x05,
    /// The details of the TLS session of the client, with options of its own.
    Ssl = 0x20,
    /// The version of TLS, in US-ASCII. Only inside [`Ssl`](Self::Ssl).
    SslVersion = 0x21,
    /// The common name of the certificate of the client, in UTF-8. Only inside [`Ssl`](Self::Ssl).
    SslCn = 0x22,
    /// The name of the cipher suite, in US-ASCII. Only inside [`Ssl`](Self::Ssl).
    SslCipher = 0x23,
    /// The signature algorithm of the certificate, in US-ASCII. Only inside [`Ssl`](Self::Ssl).
    SslSigAlg = 0x24,
    /// The key algorithm of the certificate, in US-ASCII. Only inside [`Ssl`](Self::Ssl).
    SslKeyAlg = 0x25,
    /// The name of the network namespace, in US-ASCII.
    Netns = 0x30,
    /// An option type that is not officially defined in the spec. May be used for nonstandard options.
    Unknown(u8) = 0x00,
}

impl HaproxyOptionType {
    /// Returns the [`HaproxyOptionType`] for a specific byte value as defined in the PROXY protocol 1.5 spec.
    ///
    /// If the byte value is not an official one, it will return [`Unknown`](Self::Unknown).
    pub fn from_code(code: u8) -> Self {
        match code {
            0x01 => Self::Alpn,
            0x02 => Self::Authority,
            0x03 => Self::Crc32c,
            0x04 => Self::Noop,
            0x05 => Self::UniqueId,
            0x20 => Self::Ssl,
            0x21 => Self::SslVersion,
            0x22 => Self::SslCn,
            0x23 => Self::SslCipher,
            0x24 => Self::SslSigAlg,
            0x25 => Self::SslKeyAlg,
            0x30 => Self::Netns,
            other => Self::Unknown(other),
        }
    }

    /// Returns the byte value of this [`HaproxyOptionType`] as defined in the PROXY protocol 1.5 spec.
    pub fn code(&self) -> u8 {
        match *self {
            Self::Alpn => 0x01,
            Self::Authority => 0x02,
            Self::Crc32c => 0x03,
            Self::Noop => 0x04,
            Self::UniqueId => 0x05,
            Self::Ssl => 0x20,
            Self::SslVersion => 0x21,
            Self::SslCn => 0x22,
            Self::SslCipher => 0x23,
            Self::SslSigAlg => 0x24,
            Self::SslKeyAlg => 0x25,
            Self::Netns => 0x30,
            Self::Unknown(code) => code,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code() {
        for code in 0..=u8::MAX {
            assert_eq!(HaproxyOptionType::from_code(code).code(), code);
        }
        assert_eq!(
            HaproxyOptionType::from_code(0x02),
            HaproxyOptionType::Authority
        );
        assert_eq!(
            HaproxyOptionType::from_code(0xE0),
            HaproxyOptionType::Unknown(0xE0)
        );
    }
}
