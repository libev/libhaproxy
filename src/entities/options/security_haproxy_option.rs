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

use crate::entities::{HaproxyOption, HaproxyOptionType};

/// Represents an option of the type [`Ssl`](crate::entities::HaproxyOptionType::Ssl). This option encapsulates other
/// options and has additional information like verification information and a client bit field.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SecurityHaproxyOption {
    // The client bit field and the verification result come first, at least 5 bytes
    content: Vec<u8>,
    options: Vec<HaproxyOption>,
}

/// The [`HaproxyOptionType`] of every [`SecurityHaproxyOption`].
static TYPE: HaproxyOptionType = HaproxyOptionType::Ssl;

impl SecurityHaproxyOption {
    /// The bit of the client bit field for `PP2_CLIENT_SSL`.
    pub const CLIENT_SSL: u8 = 0x01;
    /// The bit of the client bit field for `PP2_CLIENT_CERT_CONN`.
    pub const CLIENT_CERT_CONN: u8 = 0x02;
    /// The bit of the client bit field for `PP2_CLIENT_CERT_SESS`.
    pub const CLIENT_CERT_SESS: u8 = 0x04;

    pub(crate) fn new(content: Vec<u8>, options: Vec<HaproxyOption>) -> Self {
        Self { content, options }
    }

    /// Returns the [`HaproxyOptionType`] of this option.
    pub fn option_type(&self) -> HaproxyOptionType {
        TYPE
    }

    /// Returns the raw client bit field, made of the `CLIENT_*` bits.
    pub fn flags_raw(&self) -> u8 {
        self.content[0]
    }

    /// Returns the verification result.
    pub fn verify(&self) -> u32 {
        u32::from_be_bytes([
            self.content[1],
            self.content[2],
            self.content[3],
            self.content[4],
        ])
    }

    /// Returns the encapsulated options.
    pub fn options(&self) -> &[HaproxyOption] {
        &self.options
    }

    /// Returns the raw content of this option.
    pub fn content(&self) -> &[u8] {
        &self.content
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::{DefaultHaproxyOption, HaproxyOptionType};

    #[test]
    fn ssl() {
        let version = HaproxyOption::Other(DefaultHaproxyOption::new(
            HaproxyOptionType::SslVersion,
            b"TLSv1.3".to_vec(),
        ));
        let mut content = vec![SecurityHaproxyOption::CLIENT_SSL, 0, 0, 0, 1];
        content.extend_from_slice(b"\x21\x00\x07TLSv1.3");
        let ssl = SecurityHaproxyOption::new(content.clone(), vec![version.clone()]);
        assert_eq!(ssl.flags_raw(), SecurityHaproxyOption::CLIENT_SSL);
        assert_eq!(ssl.verify(), 1);
        assert_eq!(ssl.options(), [version]);
        assert_eq!(ssl.content(), content);
    }
}
