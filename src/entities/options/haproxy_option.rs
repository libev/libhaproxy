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

use crate::entities::{DefaultHaproxyOption, HaproxyOptionType, SecurityHaproxyOption};

/// A Type-Length Value (option) that can be added to the PROXY protocol to include additional information like SSL
/// information.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HaproxyOption {
    /// An option of the type [`Ssl`](HaproxyOptionType::Ssl).
    Ssl(SecurityHaproxyOption),
    /// An option of any other type.
    Other(DefaultHaproxyOption),
}

impl HaproxyOption {
    /// Returns the [`HaproxyOptionType`] of this option.
    pub fn option_type(&self) -> HaproxyOptionType {
        match self {
            Self::Ssl(_) => HaproxyOptionType::Ssl,
            Self::Other(option) => option.option_type(),
        }
    }

    /// Returns the raw content of this option.
    pub fn content(&self) -> &[u8] {
        match self {
            Self::Ssl(option) => option.content(),
            Self::Other(option) => option.content(),
        }
    }

    /// Whether this option is of the type [`Ssl`](HaproxyOptionType::Ssl), a [`SecurityHaproxyOption`].
    pub fn is_security(&self) -> bool {
        self.option_type() == HaproxyOptionType::Ssl
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_type() {
        let option = HaproxyOption::Other(DefaultHaproxyOption::new(
            HaproxyOptionType::Authority,
            b"example.com".to_vec(),
        ));
        assert_eq!(option.option_type(), HaproxyOptionType::Authority);
        assert_eq!(option.content(), b"example.com");
        let option = HaproxyOption::Ssl(SecurityHaproxyOption::new(vec![0; 5], Vec::new()));
        assert_eq!(option.option_type(), HaproxyOptionType::Ssl);
        assert_eq!(option.content(), [0; 5]);
    }
}
