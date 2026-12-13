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

use crate::events::MessageSendEvent;
use crate::utils::codec::haproxy_message_encoder;
use bytes::BytesMut;
use libev::entities::channel::middleman::BufferedChannel;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::requests::sockactions::SocketAction;
use std::io;

/// Handler that sends the header of the PROXY protocol, for example from a load balancer to a server.
///
/// Add it as an event listener of a [`SocketManager`](libev::SocketManager) before the listeners of the
/// application, then connect to the server. A next listener pushes a [`MessageSendEvent`] with
/// [`send_event`](BufferedChannel::send_event), usually in [`on_ready`](ListenerAdapter::on_ready) before anything
/// else is written, and the handler sends its message as the header. Every other message passes through.
#[derive(Clone, Copy, Debug, Default)]
pub struct HaproxySendHandler;

impl HaproxySendHandler {
    /// Creates a handler.
    pub fn new() -> Self {
        Self
    }
}

impl EventListener<BytesMut, BytesMut, MessageSendEvent> for HaproxySendHandler {
    async fn handle_event(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        event: Box<MessageSendEvent>,
    ) -> io::Result<()> {
        let header = haproxy_message_encoder::handle(event.message());
        channel.send_message(header).complete()
    }
}

impl ListenerAdapter<BytesMut, BytesMut, MessageSendEvent> for HaproxySendHandler {
    async fn on_message_received(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        channel.on_message_received(message);
        Ok(())
    }

    async fn write(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        channel.write(message)
    }
}
