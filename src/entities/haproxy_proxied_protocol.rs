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

/// A protocol proxied by haproxy which is represented by its transport protocol and address family.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HaproxyProxiedProtocol {
    /// The UNKNOWN represents a connection which was forwarded for an unknown protocol and an unknown address
    /// family.
    Unknown = 0x00,
    /// The TCP4 represents a connection which was forwarded for an IPv4 client over TCP.
    Tcp4 = 0x11,
    /// The TCP6 represents a connection which was forwarded for an IPv6 client over TCP.
    Tcp6 = 0x21,
    /// The UDP4 represents a connection which was forwarded for an IPv4 client over UDP.
    Udp4 = 0x12,
    /// The UDP6 represents a connection which was forwarded for an IPv6 client over UDP.
    Udp6 = 0x22,
    /// The UNIX_STREAM represents a connection which was forwarded for a UNIX stream socket.
    UnixStream = 0x31,
    /// The UNIX_DGRAM represents a connection which was forwarded for a UNIX datagram socket.
    UnixDgram = 0x32,
}

impl HaproxyProxiedProtocol {
    /// Returns the [`HaproxyProxiedProtocol`] represented by the specified byte, or `None` if the transport protocol
    /// and address family are not known.
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::Unknown),
            0x11 => Some(Self::Tcp4),
            0x12 => Some(Self::Udp4),
            0x21 => Some(Self::Tcp6),
            0x22 => Some(Self::Udp6),
            0x31 => Some(Self::UnixStream),
            0x32 => Some(Self::UnixDgram),
            _ => None,
        }
    }

    /// Returns the byte value of this protocol and address family.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// The length of the address block of version 2.
    pub(crate) fn address_length(self) -> usize {
        match self {
            Self::Unknown => 0,
            Self::Tcp4 | Self::Udp4 => 12,
            Self::Tcp6 | Self::Udp6 => 36,
            Self::UnixStream | Self::UnixDgram => 216,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code() {
        for code in 0..=u8::MAX {
            if let Some(protocol) = HaproxyProxiedProtocol::from_code(code) {
                assert_eq!(protocol.code(), code);
            }
        }
        assert_eq!(HaproxyProxiedProtocol::from_code(0x13), None);
        assert_eq!(HaproxyProxiedProtocol::from_code(0x41), None);
    }
}
