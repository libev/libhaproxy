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
    DefaultHaproxyOption, HaproxyAddress, HaproxyCommand, HaproxyMessage, HaproxyOption,
    HaproxyOptionType, HaproxyProxiedProtocol, HaproxyVersion, SecurityHaproxyOption,
    UNIX_ADDRESS_LENGTH, trim,
};
use crate::errors::DecoderError;
use crate::utils::codec::{
    MAX_UNIQUE_ID_LENGTH, SIGNATURE, V1_MAX_LENGTH, V1_PREFIX, V2_HEADER_LENGTH, crc32c,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Decodes the header at the start of `data`, version 1 or 2.
///
/// Returns the message and the length of the header, or `None` if more bytes are needed.
///
/// # Errors
///
/// Returns an error if the bytes are not a valid header. A connection that does not start with a header is an error
/// too, the decoder never guesses.
pub fn handle(data: &[u8]) -> Result<Option<(HaproxyMessage, usize)>, DecoderError> {
    if starts_with(data, &SIGNATURE) {
        decode_v2(data)
    } else if starts_with(data, V1_PREFIX) {
        decode_v1(data)
    } else {
        Err(DecoderError::invalid(
            "header must start with the signature of version 1 or 2",
        ))
    }
}

/// Whether `data` starts with `prefix`, or with a part of it if `data` is shorter.
fn starts_with(data: &[u8], prefix: &[u8]) -> bool {
    let length = data.len().min(prefix.len());
    data[..length] == prefix[..length]
}

fn decode_v1(data: &[u8]) -> Result<Option<(HaproxyMessage, usize)>, DecoderError> {
    let window = &data[..data.len().min(V1_MAX_LENGTH)];
    let Some(end) = window.iter().position(|&byte| byte == b'\n') else {
        if data.len() >= V1_MAX_LENGTH {
            return Err(DecoderError::invalid(format!(
                "header may not be longer than {V1_MAX_LENGTH} bytes"
            )));
        }
        return Ok(None);
    };
    if data[end - 1] != b'\r' {
        return Err(DecoderError::invalid("header must end with CRLF"));
    }
    let raw = std::str::from_utf8(&data[..end - 1])
        .ok()
        .filter(|line| line.is_ascii())
        .ok_or_else(|| DecoderError::invalid("header must be US-ASCII"))?;
    let mut fields = raw.split(' ').skip(1);
    let protocol = fields.next().unwrap_or_default();
    let (protocol, ipv4) = match protocol {
        // Anything after UNKNOWN is ignored
        "UNKNOWN" => {
            let message = HaproxyMessage::new(
                HaproxyVersion::V1,
                HaproxyCommand::Proxy,
                HaproxyProxiedProtocol::Unknown,
                None,
                None,
            );
            return Ok(Some((message, end + 1)));
        }
        "TCP4" => (HaproxyProxiedProtocol::Tcp4, true),
        "TCP6" => (HaproxyProxiedProtocol::Tcp6, false),
        other => {
            return Err(DecoderError::UnsupportedProtocol {
                protocol: other.to_owned(),
            });
        }
    };
    let fields: Vec<&str> = fields.collect();
    let [remote, local, remote_port, local_port] = fields[..] else {
        return Err(DecoderError::invalid(format!(
            "header must have 6 fields. Provided: {}",
            fields.len() + 2
        )));
    };
    let remote = SocketAddr::new(parse_ip(remote, ipv4)?, parse_port(remote_port)?);
    let local = SocketAddr::new(parse_ip(local, ipv4)?, parse_port(local_port)?);
    let message = HaproxyMessage::new(
        HaproxyVersion::V1,
        HaproxyCommand::Proxy,
        protocol,
        Some(HaproxyAddress::Inet(remote)),
        Some(HaproxyAddress::Inet(local)),
    );
    Ok(Some((message, end + 1)))
}

fn parse_ip(text: &str, ipv4: bool) -> Result<IpAddr, DecoderError> {
    match text.parse::<IpAddr>() {
        Ok(address) if address.is_ipv4() == ipv4 => Ok(address),
        _ => {
            let family = if ipv4 { "IPv4" } else { "IPv6" };
            Err(DecoderError::invalid(format!(
                "address is not a valid {family} address. Provided: \"{text}\""
            )))
        }
    }
}

fn parse_port(text: &str) -> Result<u16, DecoderError> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match text.parse() {
        Ok(port) if digits && !(text.len() > 1 && text.starts_with('0')) => Ok(port),
        _ => Err(DecoderError::invalid(format!(
            "port must be between 0 and 65535. Provided: \"{text}\""
        ))),
    }
}

fn decode_v2(data: &[u8]) -> Result<Option<(HaproxyMessage, usize)>, DecoderError> {
    if data.len() < V2_HEADER_LENGTH {
        return Ok(None);
    } else if HaproxyVersion::from_code(data[12]) != Some(HaproxyVersion::V2) {
        return Err(DecoderError::UnsupportedVersion {
            version: data[12] >> 4,
        });
    }
    let command = HaproxyCommand::from_code(data[12]).ok_or(DecoderError::UnsupportedCommand {
        command: data[12] & 0x0F,
    })?;
    let protocol = HaproxyProxiedProtocol::from_code(data[13]).ok_or_else(|| {
        DecoderError::UnsupportedProtocol {
            protocol: format!("{:#04x}", data[13]),
        }
    })?;
    let length = V2_HEADER_LENGTH + usize::from(u16::from_be_bytes([data[14], data[15]]));
    if data.len() < length {
        return Ok(None);
    }
    let header = &data[..length];
    // The addresses and TLVs of LOCAL and of an unknown protocol are skipped
    if command == HaproxyCommand::Local || protocol == HaproxyProxiedProtocol::Unknown {
        let message = HaproxyMessage::new(
            HaproxyVersion::V2,
            command,
            HaproxyProxiedProtocol::Unknown,
            None,
            None,
        );
        return Ok(Some((message, length)));
    }
    let address_length = protocol.address_length();
    if length - V2_HEADER_LENGTH < address_length {
        return Err(DecoderError::invalid(format!(
            "addresses of {protocol:?} may not be shorter than {address_length} bytes. Provided: {}",
            length - V2_HEADER_LENGTH
        )));
    }
    let addresses = &header[V2_HEADER_LENGTH..V2_HEADER_LENGTH + address_length];
    let (remote, local) = read_addresses(protocol, addresses);
    let mut message = HaproxyMessage::new(
        HaproxyVersion::V2,
        HaproxyCommand::Proxy,
        protocol,
        Some(remote),
        Some(local),
    );
    let mut checksum = None;
    let options = read_options(
        header,
        V2_HEADER_LENGTH + address_length,
        length,
        Some(&mut checksum),
    )?;
    if let Some(offset) = checksum {
        let expected = u32::from_be_bytes(array(header, offset));
        let mut copy = header.to_vec();
        copy[offset..offset + 4].fill(0);
        if crc32c(&copy) != expected {
            return Err(DecoderError::invalid(
                "checksum must match the CRC32C of the header",
            ));
        }
    }
    message.set_options(options);
    Ok(Some((message, length)))
}

/// The remote and the local address in the address block of a protocol other than `Unknown`.
fn read_addresses(
    protocol: HaproxyProxiedProtocol,
    addresses: &[u8],
) -> (HaproxyAddress, HaproxyAddress) {
    let port = |offset| u16::from_be_bytes(array(addresses, offset));
    let inet = |ip: IpAddr, port| HaproxyAddress::Inet(SocketAddr::new(ip, port));
    match protocol {
        HaproxyProxiedProtocol::Tcp4 | HaproxyProxiedProtocol::Udp4 => (
            inet(Ipv4Addr::from(array::<4>(addresses, 0)).into(), port(8)),
            inet(Ipv4Addr::from(array::<4>(addresses, 4)).into(), port(10)),
        ),
        HaproxyProxiedProtocol::Tcp6 | HaproxyProxiedProtocol::Udp6 => (
            inet(Ipv6Addr::from(array::<16>(addresses, 0)).into(), port(32)),
            inet(Ipv6Addr::from(array::<16>(addresses, 16)).into(), port(34)),
        ),
        _ => {
            let (remote, local) = addresses.split_at(UNIX_ADDRESS_LENGTH);
            (
                HaproxyAddress::Unix(trim(remote.to_vec())),
                HaproxyAddress::Unix(trim(local.to_vec())),
            )
        }
    }
}

/// Reads the options of `header[offset..end]`. `checksum` gets the offset of the content of the CRC32C option, only
/// for the options that are not inside another one.
fn read_options(
    header: &[u8],
    mut offset: usize,
    end: usize,
    mut checksum: Option<&mut Option<usize>>,
) -> Result<Vec<HaproxyOption>, DecoderError> {
    let mut options = Vec::new();
    while offset < end {
        if end - offset < 3 {
            return Err(DecoderError::invalid(format!(
                "option may not be shorter than 3 bytes. Provided: {}",
                end - offset
            )));
        }
        let option_type = HaproxyOptionType::from_code(header[offset]);
        let length = usize::from(u16::from_be_bytes(array(header, offset + 1)));
        let start = offset + 3;
        if end - start < length {
            return Err(DecoderError::invalid(format!(
                "option {option_type:?} may not be longer than the header. Provided: {length}"
            )));
        }
        let content = header[start..start + length].to_vec();
        let option = match option_type {
            HaproxyOptionType::Ssl if length < 5 => {
                return Err(DecoderError::invalid(format!(
                    "option Ssl may not be shorter than 5 bytes. Provided: {length}"
                )));
            }
            HaproxyOptionType::Ssl => {
                let encapsulated = read_options(header, start + 5, start + length, None)?;
                HaproxyOption::Ssl(SecurityHaproxyOption::new(content, encapsulated))
            }
            HaproxyOptionType::Crc32c if checksum.is_some() && length != 4 => {
                return Err(DecoderError::invalid(format!(
                    "option Crc32c must be 4 bytes long. Provided: {length}"
                )));
            }
            HaproxyOptionType::UniqueId if length > MAX_UNIQUE_ID_LENGTH => {
                return Err(DecoderError::invalid(format!(
                    "option UniqueId may not be longer than {MAX_UNIQUE_ID_LENGTH} bytes. Provided: {length}"
                )));
            }
            _ => HaproxyOption::Other(DefaultHaproxyOption::new(option_type, content)),
        };
        if let (HaproxyOptionType::Crc32c, Some(checksum)) = (option_type, checksum.as_deref_mut())
        {
            *checksum = Some(start);
        }
        options.push(option);
        offset = start + length;
    }
    Ok(options)
}

/// The `N` bytes at `offset`.
fn array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut array = [0; N];
    array.copy_from_slice(&data[offset..offset + N]);
    array
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::EntityBuilder;

    fn decode(data: &[u8]) -> Result<Option<(HaproxyMessage, usize)>, DecoderError> {
        handle(data)
    }

    fn error(data: &[u8]) -> String {
        decode(data).unwrap_err().to_string()
    }

    fn address(address: &str) -> HaproxyAddress {
        HaproxyAddress::Inet(address.parse().unwrap())
    }

    #[test]
    fn v1_tcp4() {
        let data = b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\nGET";
        let (message, length) = decode(data).unwrap().unwrap();
        assert_eq!(length, data.len() - 3);
        assert_eq!(message.version(), HaproxyVersion::V1);
        assert_eq!(message.protocol(), HaproxyProxiedProtocol::Tcp4);
        assert_eq!(message.remote_address(), Some(&address("192.0.2.1:56324")));
        assert_eq!(message.local_address(), Some(&address("198.51.100.1:443")));
    }

    #[test]
    fn v1_tcp6() {
        let data = b"PROXY TCP6 2001:db8::1 2001:DB8::2 0 65535\r\n";
        let (message, length) = decode(data).unwrap().unwrap();
        assert_eq!(length, data.len());
        assert_eq!(message.protocol(), HaproxyProxiedProtocol::Tcp6);
        assert_eq!(message.remote_address(), Some(&address("[2001:db8::1]:0")));
        assert_eq!(
            message.local_address(),
            Some(&address("[2001:db8::2]:65535"))
        );
    }

    #[test]
    fn v1_unknown() {
        let (message, length) = decode(b"PROXY UNKNOWN\r\n").unwrap().unwrap();
        assert_eq!(length, 15);
        assert_eq!(
            (message.version(), message.protocol()),
            (HaproxyVersion::V1, HaproxyProxiedProtocol::Unknown)
        );
        assert_eq!(message.remote_address(), None);
        // The rest of the line is ignored
        let data = b"PROXY UNKNOWN ffff:f...f:ffff ffff:f...f:ffff 65535 65535\r\n";
        let (_, length) = decode(data).unwrap().unwrap();
        assert_eq!(length, data.len());
    }

    #[test]
    fn v1_incomplete() {
        let data = b"PROXY TCP6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n";
        assert_eq!(data.len(), 104);
        for length in 0..data.len() {
            assert_eq!(decode(&data[..length]), Ok(None), "{length}");
        }
        assert!(decode(data).unwrap().is_some());
    }

    #[test]
    fn v1_invalid() {
        let text = format!("PROXY UNKNOWN {}", "a".repeat(92));
        assert_eq!(decode(text.as_bytes()), Ok(None));
        let text = format!("PROXY UNKNOWN {}\r\n", "a".repeat(91));
        assert_eq!(text.len(), 107);
        assert!(decode(text.as_bytes()).unwrap().is_some());
        let text = format!("PROXY UNKNOWN {}\r\n", "a".repeat(92));
        assert_eq!(
            error(text.as_bytes()),
            "header may not be longer than 107 bytes"
        );
        assert_eq!(error(b"PROXY UNKNOWN\n"), "header must end with CRLF");
        assert_eq!(error(b"PROXY TCP4 \xff\r\n"), "header must be US-ASCII");
        assert_eq!(
            error(b"PROXY UDP4 192.0.2.1 192.0.2.2 1 2\r\n"),
            "protocol UDP4 is not supported"
        );
        assert_eq!(
            error(b"PROXY TCP4 192.0.2.1 192.0.2.2 1\r\n"),
            "header must have 6 fields. Provided: 5"
        );
        assert_eq!(
            error(b"PROXY TCP4 192.0.2.1  192.0.2.2 1 2\r\n"),
            "header must have 6 fields. Provided: 7"
        );
        assert_eq!(
            error(b"PROXY TCP4 2001:db8::1 192.0.2.2 1 2\r\n"),
            "address is not a valid IPv4 address. Provided: \"2001:db8::1\""
        );
        assert_eq!(
            error(b"PROXY TCP6 2001:db8::1 192.0.2.2 1 2\r\n"),
            "address is not a valid IPv6 address. Provided: \"192.0.2.2\""
        );
        assert_eq!(
            error(b"PROXY TCP4 192.0.2.01 192.0.2.2 1 2\r\n"),
            "address is not a valid IPv4 address. Provided: \"192.0.2.01\""
        );
        for port in ["01", "+1", "65536", "-1", "1a"] {
            let text = format!("PROXY TCP4 192.0.2.1 192.0.2.2 {port} 2\r\n");
            assert_eq!(
                error(text.as_bytes()),
                format!("port must be between 0 and 65535. Provided: \"{port}\"")
            );
        }
    }

    #[test]
    fn no_header() {
        for data in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"PROXX",
            b"\r\n\r\n\x01",
            b"proxy ",
        ] {
            assert_eq!(
                error(data),
                "header must start with the signature of version 1 or 2"
            );
        }
    }

    fn v2(ver_cmd: u8, fam: u8, body: &[u8]) -> Vec<u8> {
        let mut data = SIGNATURE.to_vec();
        data.extend_from_slice(&[ver_cmd, fam]);
        data.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        data.extend_from_slice(body);
        data
    }

    const TCP4: [u8; 12] = [192, 0, 2, 1, 198, 51, 100, 1, 0xDC, 0x04, 0x01, 0xBB];

    #[test]
    fn v2_tcp4() {
        let mut data = v2(0x21, 0x11, &TCP4);
        data.extend_from_slice(b"GET");
        let (message, length) = decode(&data).unwrap().unwrap();
        assert_eq!(length, data.len() - 3);
        assert_eq!(
            (message.version(), message.command(), message.protocol()),
            (
                HaproxyVersion::V2,
                HaproxyCommand::Proxy,
                HaproxyProxiedProtocol::Tcp4
            )
        );
        assert_eq!(message.remote_address(), Some(&address("192.0.2.1:56324")));
        assert_eq!(message.local_address(), Some(&address("198.51.100.1:443")));
        for length in 0..length {
            assert_eq!(decode(&data[..length]), Ok(None), "{length}");
        }
    }

    #[test]
    fn v2_udp6() {
        let mut body = [0; 36];
        body[0] = 0x20;
        body[1] = 0x01;
        body[15] = 1;
        body[16] = 0x20;
        body[31] = 2;
        body[32..].copy_from_slice(&[0, 53, 0, 54]);
        let (message, _) = decode(&v2(0x21, 0x22, &body)).unwrap().unwrap();
        assert_eq!(message.protocol(), HaproxyProxiedProtocol::Udp6);
        assert_eq!(message.remote_address(), Some(&address("[2001::1]:53")));
        assert_eq!(message.local_address(), Some(&address("[2000::2]:54")));
    }

    #[test]
    fn v2_unix() {
        let mut body = vec![0; 216];
        body[..6].copy_from_slice(b"/tmp/a");
        body[108..109].copy_from_slice(b"b");
        let (message, _) = decode(&v2(0x21, 0x31, &body)).unwrap().unwrap();
        assert_eq!(message.protocol(), HaproxyProxiedProtocol::UnixStream);
        assert_eq!(
            message.remote_address(),
            Some(&HaproxyAddress::Unix(b"/tmp/a".to_vec()))
        );
        assert_eq!(
            message.local_address(),
            Some(&HaproxyAddress::Unix(b"b".to_vec()))
        );
    }

    #[test]
    fn v2_local_and_unknown() {
        // The address block is skipped, whatever the length
        let (message, length) = decode(&v2(0x20, 0x11, &TCP4)).unwrap().unwrap();
        assert_eq!(length, 28);
        assert_eq!(message, EntityBuilder::local_message());
        let (message, _) = decode(&v2(0x20, 0x00, &[])).unwrap().unwrap();
        assert_eq!(message, EntityBuilder::local_message());
        let (message, length) = decode(&v2(0x21, 0x00, &[1, 2, 3])).unwrap().unwrap();
        assert_eq!(length, 19);
        assert_eq!(message, EntityBuilder::unknown_message());
    }

    #[test]
    fn v2_invalid() {
        assert_eq!(error(&v2(0x11, 0x11, &TCP4)), "version 1 is not supported");
        assert_eq!(error(&v2(0x22, 0x11, &TCP4)), "command 2 is not supported");
        assert_eq!(
            error(&v2(0x21, 0x13, &TCP4)),
            "protocol 0x13 is not supported"
        );
        assert_eq!(
            error(&v2(0x21, 0x41, &TCP4)),
            "protocol 0x41 is not supported"
        );
        assert_eq!(
            error(&v2(0x21, 0x21, &TCP4)),
            "addresses of Tcp6 may not be shorter than 36 bytes. Provided: 12"
        );
    }

    fn tlv(option_type: u8, content: &[u8]) -> Vec<u8> {
        let mut data = vec![option_type];
        data.extend_from_slice(&u16::try_from(content.len()).unwrap().to_be_bytes());
        data.extend_from_slice(content);
        data
    }

    fn option(option_type: HaproxyOptionType, content: &[u8]) -> HaproxyOption {
        HaproxyOption::Other(DefaultHaproxyOption::new(option_type, content.to_vec()))
    }

    #[test]
    fn v2_options() {
        let mut ssl = vec![0x07, 0, 0, 0, 1];
        ssl.extend(tlv(0x21, b"TLSv1.3"));
        ssl.extend(tlv(0x22, b"example.com"));
        let mut body = TCP4.to_vec();
        body.extend(tlv(0x01, b"h2"));
        body.extend(tlv(0x20, &ssl));
        body.extend(tlv(0x04, &[]));
        body.extend(tlv(0xE0, b"custom"));
        let (message, _) = decode(&v2(0x21, 0x11, &body)).unwrap().unwrap();
        let encapsulated = vec![
            option(HaproxyOptionType::SslVersion, b"TLSv1.3"),
            option(HaproxyOptionType::SslCn, b"example.com"),
        ];
        assert_eq!(
            message.options(),
            [
                option(HaproxyOptionType::Alpn, b"h2"),
                HaproxyOption::Ssl(SecurityHaproxyOption::new(ssl, encapsulated.clone())),
                option(HaproxyOptionType::Noop, b""),
                option(HaproxyOptionType::Unknown(0xE0), b"custom"),
            ]
        );
        let HaproxyOption::Ssl(ssl) = &message.options()[1] else {
            panic!("option must be Ssl");
        };
        assert_eq!(
            ssl.flags_raw(),
            SecurityHaproxyOption::CLIENT_SSL
                | SecurityHaproxyOption::CLIENT_CERT_CONN
                | SecurityHaproxyOption::CLIENT_CERT_SESS
        );
        assert_eq!(ssl.verify(), 1);
        assert_eq!(ssl.options(), encapsulated);
    }

    #[test]
    fn v2_invalid_options() {
        let invalid = |options: &[u8]| {
            let mut body = TCP4.to_vec();
            body.extend_from_slice(options);
            error(&v2(0x21, 0x11, &body))
        };
        assert_eq!(
            invalid(&[0x04, 0]),
            "option may not be shorter than 3 bytes. Provided: 2"
        );
        assert_eq!(
            invalid(&[0x02, 0, 2, b'a']),
            "option Authority may not be longer than the header. Provided: 2"
        );
        assert_eq!(
            invalid(&tlv(0x20, &[0, 0, 0, 0])),
            "option Ssl may not be shorter than 5 bytes. Provided: 4"
        );
        let mut ssl = vec![0, 0, 0, 0, 0];
        ssl.extend_from_slice(&[0x21, 0, 9]);
        assert_eq!(
            invalid(&tlv(0x20, &ssl)),
            "option SslVersion may not be longer than the header. Provided: 9"
        );
        assert_eq!(
            invalid(&tlv(0x03, &[0, 0, 0])),
            "option Crc32c must be 4 bytes long. Provided: 3"
        );
        assert_eq!(
            invalid(&tlv(0x05, &[b'a'; 129])),
            "option UniqueId may not be longer than 128 bytes. Provided: 129"
        );
    }

    #[test]
    fn v2_checksum() {
        let mut body = TCP4.to_vec();
        body.extend(tlv(0x03, &[0; 4]));
        let mut data = v2(0x21, 0x11, &body);
        let crc = crc32c(&data);
        let offset = data.len() - 4;
        data[offset..].copy_from_slice(&crc.to_be_bytes());
        let (message, _) = decode(&data).unwrap().unwrap();
        assert_eq!(
            message.options(),
            [option(HaproxyOptionType::Crc32c, &crc.to_be_bytes())]
        );
        data[16] ^= 1;
        assert_eq!(error(&data), "checksum must match the CRC32C of the header");
    }
}
