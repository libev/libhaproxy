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

use std::fmt;

/// The bytes could not be decoded as a header.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecoderError {
    /// The version 2 header holds a version that is not supported.
    UnsupportedVersion {
        /// The value of the version field.
        version: u8,
    },
    /// The version 2 header holds a command that is not supported.
    UnsupportedCommand {
        /// The value of the command field.
        command: u8,
    },
    /// The header holds a protocol that is not supported.
    UnsupportedProtocol {
        /// The protocol of version 1, or the address family and transport byte of version 2.
        protocol: String,
    },
    /// A field holds a value that is not valid, or the header is not complete.
    InvalidValue {
        /// Describes the value.
        message: String,
    },
}

impl DecoderError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidValue {
            message: message.into(),
        }
    }
}

impl fmt::Display for DecoderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion { version } => {
                write!(f, "version {version} is not supported")
            }
            Self::UnsupportedCommand { command } => {
                write!(f, "command {command} is not supported")
            }
            Self::UnsupportedProtocol { protocol } => {
                write!(f, "protocol {protocol} is not supported")
            }
            Self::InvalidValue { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for DecoderError {}

impl From<DecoderError> for std::io::Error {
    fn from(error: DecoderError) -> Self {
        Self::new(std::io::ErrorKind::InvalidData, error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display() {
        let error = DecoderError::UnsupportedVersion { version: 3 };
        assert_eq!(error.to_string(), "version 3 is not supported");
        let error = DecoderError::UnsupportedCommand { command: 2 };
        assert_eq!(error.to_string(), "command 2 is not supported");
        let error = DecoderError::UnsupportedProtocol {
            protocol: String::from("UDP4"),
        };
        assert_eq!(error.to_string(), "protocol UDP4 is not supported");
        let error: std::io::Error = DecoderError::invalid("x").into();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "x");
    }
}
