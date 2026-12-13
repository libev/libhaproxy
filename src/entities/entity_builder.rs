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

use crate::entities::{
    HaproxyAddress, HaproxyCommand, HaproxyMessage, HaproxyProxiedProtocol, HaproxyVersion,
    UNIX_ADDRESS_LENGTH, trim,
};
use std::io;
use std::net::SocketAddr;

/// Creates the [`HaproxyMessage`] to send with [`HaproxySendHandler`](crate::handle::HaproxySendHandler).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntityBuilder;

impl EntityBuilder {
    /// Creates a version 2 message of a TCP connection from `remote` to `local`.
    ///
    /// The protocol is [`Tcp4`](HaproxyProxiedProtocol::Tcp4) if both addresses are IPv4, otherwise
    /// [`Tcp6`](HaproxyProxiedProtocol::Tcp6) with an IPv4 address mapped to IPv6.
    pub fn stream_message(remote: SocketAddr, local: SocketAddr) -> HaproxyMessage {
        Self::inet_message(
            HaproxyProxiedProtocol::Tcp4,
            HaproxyProxiedProtocol::Tcp6,
            remote,
            local,
        )
    }

    /// Creates a version 2 message of a UDP connection from `remote` to `local`.
    ///
    /// The protocol is [`Udp4`](HaproxyProxiedProtocol::Udp4) if both addresses are IPv4, otherwise
    /// [`Udp6`](HaproxyProxiedProtocol::Udp6) with an IPv4 address mapped to IPv6.
    pub fn packet_message(remote: SocketAddr, local: SocketAddr) -> HaproxyMessage {
        Self::inet_message(
            HaproxyProxiedProtocol::Udp4,
            HaproxyProxiedProtocol::Udp6,
            remote,
            local,
        )
    }

    /// Creates a version 2 message of a [`UnixStream`](HaproxyProxiedProtocol::UnixStream) connection from `remote`
    /// to `local`. Zero bytes at the end of a path are removed.
    ///
    /// # Errors
    ///
    /// Returns an error if a path is longer than 108 bytes.
    pub fn unix_stream_message(
        remote: impl Into<Vec<u8>>,
        local: impl Into<Vec<u8>>,
    ) -> io::Result<HaproxyMessage> {
        Self::unix_message(
            HaproxyProxiedProtocol::UnixStream,
            remote.into(),
            local.into(),
        )
    }

    /// Creates a version 2 message of a [`UnixDgram`](HaproxyProxiedProtocol::UnixDgram) connection from `remote`
    /// to `local`. Zero bytes at the end of a path are removed.
    ///
    /// # Errors
    ///
    /// Returns an error if a path is longer than 108 bytes.
    pub fn unix_packet_message(
        remote: impl Into<Vec<u8>>,
        local: impl Into<Vec<u8>>,
    ) -> io::Result<HaproxyMessage> {
        Self::unix_message(
            HaproxyProxiedProtocol::UnixDgram,
            remote.into(),
            local.into(),
        )
    }

    /// Creates a version 2 message of a connection made by the load balancer itself, for example for a health
    /// check.
    pub fn local_message() -> HaproxyMessage {
        HaproxyMessage::new(
            HaproxyVersion::V2,
            HaproxyCommand::Local,
            HaproxyProxiedProtocol::Unknown,
            None,
            None,
        )
    }

    /// Creates a version 2 message of a connection with an unknown protocol, without addresses.
    pub fn unknown_message() -> HaproxyMessage {
        HaproxyMessage::new(
            HaproxyVersion::V2,
            HaproxyCommand::Proxy,
            HaproxyProxiedProtocol::Unknown,
            None,
            None,
        )
    }

    fn inet_message(
        ipv4: HaproxyProxiedProtocol,
        ipv6: HaproxyProxiedProtocol,
        mut remote: SocketAddr,
        mut local: SocketAddr,
    ) -> HaproxyMessage {
        let protocol = if remote.is_ipv4() && local.is_ipv4() {
            ipv4
        } else {
            for address in [&mut remote, &mut local] {
                if let SocketAddr::V4(v4) = *address {
                    *address = SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port());
                }
            }
            ipv6
        };
        HaproxyMessage::new(
            HaproxyVersion::V2,
            HaproxyCommand::Proxy,
            protocol,
            Some(HaproxyAddress::Inet(remote)),
            Some(HaproxyAddress::Inet(local)),
        )
    }

    fn unix_message(
        protocol: HaproxyProxiedProtocol,
        remote: Vec<u8>,
        local: Vec<u8>,
    ) -> io::Result<HaproxyMessage> {
        let (remote, local) = (trim(remote), trim(local));
        if remote.len() > UNIX_ADDRESS_LENGTH || local.len() > UNIX_ADDRESS_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "path may not be longer than {UNIX_ADDRESS_LENGTH} bytes. Provided: {}",
                    remote.len().max(local.len())
                ),
            ));
        }
        Ok(HaproxyMessage::new(
            HaproxyVersion::V2,
            HaproxyCommand::Proxy,
            protocol,
            Some(HaproxyAddress::Unix(remote)),
            Some(HaproxyAddress::Unix(local)),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    fn inet(address: &str) -> HaproxyAddress {
        HaproxyAddress::Inet(address.parse().unwrap())
    }

    fn path(path: &[u8]) -> HaproxyAddress {
        HaproxyAddress::Unix(path.to_vec())
    }

    #[test]
    fn stream_message() {
        let message =
            EntityBuilder::stream_message(address("192.0.2.1:56324"), address("198.51.100.1:443"));
        assert_eq!(
            (message.version(), message.command(), message.protocol()),
            (
                HaproxyVersion::V2,
                HaproxyCommand::Proxy,
                HaproxyProxiedProtocol::Tcp4
            )
        );
        assert_eq!(message.remote_address(), Some(&inet("192.0.2.1:56324")));
        assert_eq!(message.local_address(), Some(&inet("198.51.100.1:443")));
        assert!(message.options().is_empty());
        let message =
            EntityBuilder::stream_message(address("[2001:db8::1]:1"), address("[2001:db8::2]:2"));
        assert_eq!(message.protocol(), HaproxyProxiedProtocol::Tcp6);
    }

    #[test]
    fn packet_message() {
        let message = EntityBuilder::packet_message(address("192.0.2.1:1"), address("192.0.2.2:2"));
        assert_eq!(message.protocol(), HaproxyProxiedProtocol::Udp4);
        // An IPv4 address is mapped to IPv6 if the other one is IPv6
        let message =
            EntityBuilder::packet_message(address("192.0.2.1:1"), address("[2001:db8::1]:2"));
        assert_eq!(message.protocol(), HaproxyProxiedProtocol::Udp6);
        assert_eq!(
            message.remote_address(),
            Some(&inet("[::ffff:192.0.2.1]:1"))
        );
        assert_eq!(message.local_address(), Some(&inet("[2001:db8::1]:2")));
    }

    #[test]
    fn unix_message() {
        let message = EntityBuilder::unix_packet_message(*b"/tmp/a\0\0", "/tmp/b").unwrap();
        assert_eq!(message.protocol(), HaproxyProxiedProtocol::UnixDgram);
        assert_eq!(message.remote_address(), Some(&path(b"/tmp/a")));
        assert_eq!(message.local_address(), Some(&path(b"/tmp/b")));
        // An abstract socket starts with a zero byte
        let message = EntityBuilder::unix_stream_message(*b"\0name", vec![0; 108]).unwrap();
        assert_eq!(message.protocol(), HaproxyProxiedProtocol::UnixStream);
        assert_eq!(message.remote_address(), Some(&path(b"\0name")));
        assert_eq!(message.local_address(), Some(&path(b"")));

        let error = EntityBuilder::unix_stream_message(vec![b'a'; 109], "").unwrap_err();
        assert_eq!(
            error.to_string(),
            "path may not be longer than 108 bytes. Provided: 109"
        );
    }

    #[test]
    fn local_message() {
        let message = EntityBuilder::local_message();
        assert_eq!(message.command(), HaproxyCommand::Local);
        assert_eq!(message.remote_address(), None);
        let message = EntityBuilder::unknown_message();
        assert_eq!(
            (message.command(), message.protocol()),
            (HaproxyCommand::Proxy, HaproxyProxiedProtocol::Unknown)
        );
        assert_eq!(message.remote_address(), None);
    }
}
