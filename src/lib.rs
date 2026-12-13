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

//! A collection of HAPROXY extensions for libev that make use with load balancers easier.

/// Entities representing the objects of the protocol, like the message and its options.
pub mod entities;
/// The errors of the decoder.
pub mod errors;
/// The events the handlers fire to the next listeners, or receive from them.
pub mod events;
/// The handlers that read or write the header.
pub mod handle;
mod utils;
