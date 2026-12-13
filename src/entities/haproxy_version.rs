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

/// The haproxy proxy protocol specification version.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HaproxyVersion {
    /// The ONE proxy protocol version represents a version 1 (human-readable) header.
    V1 = 0x10,
    /// The TWO proxy protocol version represents a version 2 (binary) header.
    V2 = 0x20,
}

/// The highest 4 bits of the protocol version and command byte contain the version.
static VERSION_MASK: u8 = 0xF0;

impl HaproxyVersion {
    /// Returns the [`HaproxyVersion`] represented by the highest 4 bits of the specified byte, or `None` if the
    /// version is not known.
    pub fn from_code(code: u8) -> Option<HaproxyVersion> {
        match code & VERSION_MASK {
            0x10 => Some(HaproxyVersion::V1),
            0x20 => Some(HaproxyVersion::V2),
            _ => None,
        }
    }

    /// Returns the byte value of this version.
    pub fn code(&self) -> u8 {
        *self as u8
    }
}
