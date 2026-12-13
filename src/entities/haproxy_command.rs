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

/// The command of a haproxy proxy protocol header.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HaproxyCommand {
    /// The LOCAL command represents a connection that was established on purpose by the proxy
    /// without being relayed.
    Local = 0x00,
    /// The PROXY command represents a connection that was established on behalf of another node,
    /// and reflects the original connection endpoints.
    Proxy = 0x01,
}

/// The command is specified in the lowest 4 bits of the protocol version and command byte.
static COMMAND_MASK: u8 = 0x0F;

impl HaproxyCommand {
    /// Returns the [`HaproxyCommand`] represented by the lowest 4 bits of the specified byte, or `None` if the
    /// command is not known.
    pub fn from_code(code: u8) -> Option<HaproxyCommand> {
        match code & COMMAND_MASK {
            0x00 => Some(HaproxyCommand::Local),
            0x01 => Some(HaproxyCommand::Proxy),
            _ => None,
        }
    }

    /// Returns the byte value of this command.
    pub fn code(self) -> u8 {
        self as u8
    }
}
