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

mod entity_builder;
mod haproxy_command;
mod haproxy_message;
mod haproxy_proxied_protocol;
mod haproxy_version;
mod options;

pub use crate::utils::HaproxyAddress;
pub use entity_builder::EntityBuilder;
pub use haproxy_command::HaproxyCommand;
pub use haproxy_message::HaproxyMessage;
pub(crate) use haproxy_message::{UNIX_ADDRESS_LENGTH, trim};
pub use haproxy_proxied_protocol::HaproxyProxiedProtocol;
pub use haproxy_version::HaproxyVersion;
pub use options::{DefaultHaproxyOption, HaproxyOption, HaproxyOptionType, SecurityHaproxyOption};
