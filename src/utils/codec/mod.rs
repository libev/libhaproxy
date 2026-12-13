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

pub(crate) mod haproxy_message_decoder;
pub(crate) mod haproxy_message_encoder;

/// The first bytes of a version 2 header.
pub(crate) const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// The first bytes of a version 1 header.
pub(crate) const V1_PREFIX: &[u8] = b"PROXY ";
/// The longest version 1 header, with the CRLF.
pub(crate) const V1_MAX_LENGTH: usize = 107;
/// The fixed part of a version 2 header, up to the length field.
pub(crate) const V2_HEADER_LENGTH: usize = 16;
