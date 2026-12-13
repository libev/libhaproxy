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

/// Indicates that a [`HaproxyMessage`] should be sent at the start of a channel. Push it with
/// [`send_event`](libev::entities::channel::middleman::BufferedChannel::send_event) before anything else is written,
/// [`HaproxySendHandler`](crate::handle::HaproxySendHandler) sends it as the header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageSendEvent {
    message: HaproxyMessage,
}

impl MessageSendEvent {
    /// Creates an event that sends the specified message.
    pub fn new(message: HaproxyMessage) -> Self {
        Self { message }
    }

    /// Returns the message to send.
    pub fn message(&self) -> &HaproxyMessage {
        &self.message
    }
}

impl GenericEvent for MessageSendEvent {}
