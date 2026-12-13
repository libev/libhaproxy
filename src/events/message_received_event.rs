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

use crate::entities::HaproxyMessage;
use libev::events::GenericEvent;

/// Indicates that a [`HaproxyMessage`] was received at the start of a channel. Fired right before
/// [`on_ready`](libev::hooks::ListenerAdapter::on_ready) of the next listeners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageReceivedEvent {
    message: HaproxyMessage,
}

impl MessageReceivedEvent {
    pub(crate) fn new(message: HaproxyMessage) -> Self {
        Self { message }
    }

    /// Returns the received message.
    pub fn message(&self) -> &HaproxyMessage {
        &self.message
    }
}

impl GenericEvent for MessageReceivedEvent {}
