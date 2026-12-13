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
use std::net::SocketAddr;

/// The address of one side of a connection proxied by haproxy.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HaproxyAddress {
    /// The IP address and the port of a TCP or UDP connection.
    Inet(SocketAddr),
    /// The path of a UNIX socket, without the zero bytes at its end.
    Unix(Vec<u8>),
}

impl fmt::Display for HaproxyAddress {
    /// Formats the IP address and the port, or the path with the bytes that are not printable ASCII escaped.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inet(address) => address.fmt(f),
            Self::Unix(path) => path.escape_ascii().fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display() {
        let address = HaproxyAddress::Inet("[2001:db8::1]:443".parse().unwrap());
        assert_eq!(address.to_string(), "[2001:db8::1]:443");
        assert_eq!(
            HaproxyAddress::Unix(b"/tmp/a".to_vec()).to_string(),
            "/tmp/a"
        );
        // An abstract socket starts with a zero byte
        assert_eq!(
            HaproxyAddress::Unix(b"\0name\n".to_vec()).to_string(),
            "\\x00name\\n"
        );
    }
}
