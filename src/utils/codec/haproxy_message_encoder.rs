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
    HaproxyAddress, HaproxyMessage, HaproxyOption, HaproxyOptionType, HaproxyVersion,
    UNIX_ADDRESS_LENGTH,
};
use crate::utils::codec::{SIGNATURE, V1_MAX_LENGTH, V2_HEADER_LENGTH, crc32c};
use bytes::{BufMut, BytesMut};
use std::fmt::Write;
use std::net::IpAddr;

/// Encodes the message as a header of its version. A [`Crc32c`](HaproxyOptionType::Crc32c) option gets the checksum
/// of the header.
pub fn handle(message: &HaproxyMessage) -> BytesMut {
    match message.version() {
        HaproxyVersion::V1 => encode_v1(message),
        HaproxyVersion::V2 => encode_v2(message),
    }
}

fn encode_v1(message: &HaproxyMessage) -> BytesMut {
    let mut raw = BytesMut::with_capacity(V1_MAX_LENGTH);
    match (message.remote_address(), message.local_address()) {
        (Some(HaproxyAddress::Inet(remote)), Some(HaproxyAddress::Inet(local))) => {
            let protocol = if remote.is_ipv4() { "TCP4" } else { "TCP6" };
            // Writing to a BytesMut never fails
            write!(
                raw,
                "PROXY {protocol} {} {} {} {}\r\n",
                remote.ip(),
                local.ip(),
                remote.port(),
                local.port()
            )
            .ok();
        }
        _ => raw.put_slice(b"PROXY UNKNOWN\r\n"),
    }
    raw
}

fn encode_v2(message: &HaproxyMessage) -> BytesMut {
    let mut raw = BytesMut::with_capacity(V2_HEADER_LENGTH + message.protocol().address_length());
    raw.put_slice(&SIGNATURE);
    raw.put_u8(message.version().code() | message.command().code());
    raw.put_u8(message.protocol().code());
    // The length is known at the end
    raw.put_u16(0);
    match (message.remote_address(), message.local_address()) {
        (Some(HaproxyAddress::Inet(remote)), Some(HaproxyAddress::Inet(local))) => {
            put_ip(&mut raw, remote.ip());
            put_ip(&mut raw, local.ip());
            raw.put_u16(remote.port());
            raw.put_u16(local.port());
        }
        (Some(HaproxyAddress::Unix(remote)), Some(HaproxyAddress::Unix(local))) => {
            for path in [remote, local] {
                raw.put_slice(path);
                raw.put_bytes(0, UNIX_ADDRESS_LENGTH - path.len());
            }
        }
        _ => {}
    }
    let checksum = put_options(&mut raw, message.options());
    // Only the decoder creates options, so the header is never longer than the decoded one
    let length = (raw.len() - V2_HEADER_LENGTH) as u16;
    raw[14..16].copy_from_slice(&length.to_be_bytes());
    if let Some(offset) = checksum {
        let crc = crc32c(&raw);
        raw[offset..offset + 4].copy_from_slice(&crc.to_be_bytes());
    }
    raw
}

fn put_ip(buffer: &mut BytesMut, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => buffer.put_slice(&ip.octets()),
        IpAddr::V6(ip) => buffer.put_slice(&ip.octets()),
    }
}

/// Writes the options with their raw content. Returns the offset of the content of the CRC32C option, which is
/// written as zero.
fn put_options(buffer: &mut BytesMut, options: &[HaproxyOption]) -> Option<usize> {
    let mut checksum = None;
    for option in options {
        let content = option.content();
        buffer.put_u8(option.option_type().code());
        buffer.put_u16(content.len() as u16);
        if option.option_type() == HaproxyOptionType::Crc32c {
            checksum = Some(buffer.len());
            buffer.put_u32(0);
        } else {
            buffer.put_slice(content);
        }
    }
    checksum
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::{DefaultHaproxyOption, EntityBuilder, SecurityHaproxyOption};
    use crate::utils::codec::haproxy_message_decoder;
    use std::net::SocketAddr;

    fn address(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    fn round_trip(message: &HaproxyMessage) -> BytesMut {
        let data = handle(message);
        let (decoded, length) = haproxy_message_decoder::handle(&data).unwrap().unwrap();
        assert_eq!(&decoded, message);
        assert_eq!(length, data.len());
        data
    }

    #[test]
    fn v1() {
        let message =
            EntityBuilder::stream_message(address("192.0.2.1:56324"), address("198.51.100.1:443"))
                .set_version(HaproxyVersion::V1)
                .unwrap();
        let data = round_trip(&message);
        assert_eq!(
            &data[..],
            b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n"
        );

        let message =
            EntityBuilder::stream_message(address("[2001:db8::1]:1"), address("192.0.2.1:2"))
                .set_version(HaproxyVersion::V1)
                .unwrap();
        let data = round_trip(&message);
        assert_eq!(
            &data[..],
            b"PROXY TCP6 2001:db8::1 ::ffff:192.0.2.1 1 2\r\n"
        );

        let message = EntityBuilder::unknown_message()
            .set_version(HaproxyVersion::V1)
            .unwrap();
        assert_eq!(&round_trip(&message)[..], b"PROXY UNKNOWN\r\n");
    }

    #[test]
    fn v2() {
        let message =
            EntityBuilder::stream_message(address("192.0.2.1:56324"), address("198.51.100.1:443"));
        let data = round_trip(&message);
        let mut expected = SIGNATURE.to_vec();
        expected.extend_from_slice(&[0x21, 0x11, 0, 12]);
        expected.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 1, 0xDC, 0x04, 0x01, 0xBB]);
        assert_eq!(&data[..], expected);

        let message =
            EntityBuilder::packet_message(address("[2001:db8::1]:1"), address("[2001:db8::2]:2"));
        assert_eq!(round_trip(&message).len(), 16 + 36);
        let message = EntityBuilder::unix_packet_message("/tmp/a", *b"\0name").unwrap();
        assert_eq!(round_trip(&message).len(), 16 + 216);
        let data = round_trip(&EntityBuilder::local_message());
        assert_eq!(&data[12..], [0x20, 0x00, 0, 0]);
        let data = round_trip(&EntityBuilder::unknown_message());
        assert_eq!(&data[12..], [0x21, 0x00, 0, 0]);
    }

    fn option(option_type: HaproxyOptionType, content: &[u8]) -> HaproxyOption {
        HaproxyOption::Other(DefaultHaproxyOption::new(option_type, content.to_vec()))
    }

    fn tcp4(options: Vec<HaproxyOption>) -> HaproxyMessage {
        let mut message =
            EntityBuilder::stream_message(address("192.0.2.1:1"), address("192.0.2.2:2"));
        message.set_options(options);
        message
    }

    #[test]
    fn options() {
        let encapsulated = vec![
            option(HaproxyOptionType::SslVersion, b"TLSv1.3"),
            option(HaproxyOptionType::SslCipher, b"TLS_AES_128_GCM_SHA256"),
        ];
        let mut ssl = vec![SecurityHaproxyOption::CLIENT_SSL, 0, 0, 0, 0];
        ssl.extend_from_slice(b"\x21\x00\x07TLSv1.3\x23\x00\x16TLS_AES_128_GCM_SHA256");
        let message = tcp4(vec![
            option(HaproxyOptionType::Authority, b"example.com"),
            HaproxyOption::Ssl(SecurityHaproxyOption::new(ssl, encapsulated)),
            option(HaproxyOptionType::UniqueId, &[7; 128]),
        ]);
        let data = round_trip(&message);
        assert_eq!(
            data.len(),
            16 + 12 + (3 + 11) + (3 + 5 + 3 + 7 + 3 + 22) + (3 + 128)
        );
    }

    #[test]
    fn checksum() {
        let message = tcp4(vec![option(HaproxyOptionType::Crc32c, &[0; 4])]);
        let data = handle(&message);
        let mut zeroed = data.to_vec();
        zeroed[31..35].fill(0);
        assert_eq!(&data[31..35], crc32c(&zeroed).to_be_bytes());
        // The decoder checks it, and the same message gets the same checksum again
        let (decoded, _) = haproxy_message_decoder::handle(&data).unwrap().unwrap();
        assert_eq!(
            decoded.options(),
            [option(HaproxyOptionType::Crc32c, &data[31..35])]
        );
        assert_eq!(handle(&decoded), data);
    }

    #[test]
    fn longest() {
        let noop = option(HaproxyOptionType::Noop, &[0; 65535 - 12 - 3]);
        assert_eq!(round_trip(&tcp4(vec![noop])).len(), 16 + 65535);
    }
}
