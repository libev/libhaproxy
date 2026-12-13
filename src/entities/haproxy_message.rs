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
    HaproxyAddress, HaproxyCommand, HaproxyOption, HaproxyProxiedProtocol, HaproxyVersion,
};
use std::io;

/// The length of a UNIX address in version 2, padded with zero bytes.
pub(crate) const UNIX_ADDRESS_LENGTH: usize = 108;

/// The header that a load balancer sends at the start of a connection, with the addresses of the client.
///
/// Created with [`EntityBuilder`](crate::entities::EntityBuilder).
/// [`HaproxyReceiveHandler`](crate::handle::HaproxyReceiveHandler) fires it in a
/// [`MessageReceivedEvent`](crate::events::MessageReceivedEvent).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HaproxyMessage {
    version: HaproxyVersion,
    command: HaproxyCommand,
    protocol: HaproxyProxiedProtocol,
    remote_address: Option<HaproxyAddress>,
    local_address: Option<HaproxyAddress>,
    options: Vec<HaproxyOption>,
}

impl HaproxyMessage {
    pub(crate) fn new(
        version: HaproxyVersion,
        command: HaproxyCommand,
        protocol: HaproxyProxiedProtocol,
        remote_address: Option<HaproxyAddress>,
        local_address: Option<HaproxyAddress>,
    ) -> Self {
        Self {
            version,
            command,
            protocol,
            remote_address,
            local_address,
            options: Vec::new(),
        }
    }

    /// Sets the version of the protocol.
    ///
    /// Default: [`V2`](HaproxyVersion::V2)
    ///
    /// # Errors
    ///
    /// Returns an error if the version is `V1` and the message has the `LOCAL` command, a protocol other than TCP or
    /// unknown, or options.
    pub fn set_version(mut self, version: HaproxyVersion) -> io::Result<Self> {
        if version == HaproxyVersion::V1 {
            if self.command == HaproxyCommand::Local {
                return Err(invalid("version 1 does not support command Local"));
            }
            if !matches!(
                self.protocol,
                HaproxyProxiedProtocol::Unknown
                    | HaproxyProxiedProtocol::Tcp4
                    | HaproxyProxiedProtocol::Tcp6
            ) {
                return Err(invalid(format!(
                    "version 1 does not support protocol {:?}",
                    self.protocol
                )));
            }
            if !self.options.is_empty() {
                return Err(invalid("version 1 does not support options"));
            }
        }
        self.version = version;
        Ok(self)
    }

    pub(crate) fn set_options(&mut self, options: Vec<HaproxyOption>) {
        self.options = options;
    }

    /// Returns the version of the protocol.
    pub fn version(&self) -> HaproxyVersion {
        self.version
    }

    /// Returns the command.
    pub fn command(&self) -> HaproxyCommand {
        self.command
    }

    /// Returns the protocol of the connection of the client.
    pub fn protocol(&self) -> HaproxyProxiedProtocol {
        self.protocol
    }

    /// Returns the address of the client, or `None` if the protocol is unknown.
    pub fn remote_address(&self) -> Option<&HaproxyAddress> {
        self.remote_address.as_ref()
    }

    /// Returns the address the client connected to, or `None` if the protocol is unknown.
    pub fn local_address(&self) -> Option<&HaproxyAddress> {
        self.local_address.as_ref()
    }

    /// Returns the options, in the order of the header.
    pub fn options(&self) -> &[HaproxyOption] {
        &self.options
    }
}

/// The path without the zero bytes at its end.
pub(crate) fn trim(mut path: Vec<u8>) -> Vec<u8> {
    while path.last() == Some(&0) {
        path.pop();
    }
    path
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::{DefaultHaproxyOption, EntityBuilder, HaproxyOptionType};

    #[test]
    fn set_version() {
        let message = EntityBuilder::unknown_message()
            .set_version(HaproxyVersion::V1)
            .unwrap();
        assert_eq!(message.version(), HaproxyVersion::V1);

        let error = EntityBuilder::local_message()
            .set_version(HaproxyVersion::V1)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "version 1 does not support command Local"
        );
        let udp = EntityBuilder::packet_message(
            "192.0.2.1:1".parse().unwrap(),
            "192.0.2.2:2".parse().unwrap(),
        );
        let error = udp.set_version(HaproxyVersion::V1).unwrap_err();
        assert_eq!(
            error.to_string(),
            "version 1 does not support protocol Udp4"
        );
        // A decoded message may have options
        let mut message = EntityBuilder::unknown_message();
        let noop = HaproxyOption::Other(DefaultHaproxyOption::new(
            HaproxyOptionType::Noop,
            Vec::new(),
        ));
        message.set_options(vec![noop]);
        let error = message.set_version(HaproxyVersion::V1).unwrap_err();
        assert_eq!(error.to_string(), "version 1 does not support options");
    }
}
