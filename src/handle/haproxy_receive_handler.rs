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

use crate::events::MessageReceivedEvent;
use crate::utils::codec::haproxy_message_decoder;
use bytes::{Buf, BytesMut};
use libev::entities::channel::middleman::BufferedChannel;
use libev::hooks::{EventListener, ListenerAdapter};
use log::{debug, warn};
use std::io;

type Channel = BufferedChannel<BytesMut, BytesMut>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Reading,
    Ready,
    Failed,
}

/// Handler that reads the header of the PROXY protocol at the start of every channel, on a server behind a load
/// balancer.
///
/// Add it as an event listener of a [`SocketManager`](libev::SocketManager) before the listeners of the
/// application, then bind. The next listeners get [`on_ready`](ListenerAdapter::on_ready) once the header is read,
/// with a [`MessageReceivedEvent`] as a generic event right before it, then the bytes
/// that came after the header. Version 1 and 2 are accepted.
///
/// A channel that does not start with a valid header is closed, and so is a channel that reaches the
/// [AFK timeout](libev::DefaultSocketManagerBuilder::set_afk_timeout) before its header. Accept connections only from
/// the load balancer: the header is sent by the other side, so a client could send any address.
#[derive(Clone, Debug)]
pub struct HaproxyReceiveHandler {
    status: Status,
    buffer: BytesMut,
}

impl Default for HaproxyReceiveHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl HaproxyReceiveHandler {
    /// Creates a handler.
    pub fn new() -> Self {
        Self {
            status: Status::Reading,
            buffer: BytesMut::new(),
        }
    }

    fn handle(&mut self, channel: &mut Channel) {
        let client = client(channel);
        match haproxy_message_decoder::handle(&self.buffer) {
            Ok(None) => {}
            Ok(Some((message, length))) => {
                self.buffer.advance(length);
                self.status = Status::Ready;
                let version = message.version();
                match message.remote_address() {
                    Some(remote) => debug!(
                        "{client} received header {version:?} {:?} from {remote}",
                        message.protocol()
                    ),
                    None => debug!(
                        "{client} received header {version:?} {:?}",
                        message.command()
                    ),
                }
                channel.on_generic_event(Box::new(MessageReceivedEvent::new(message)));
                channel.on_ready();
                // The client may send data in the same packet as the header; pass it through
                if !self.buffer.is_empty() {
                    channel.on_message_received(self.buffer.split());
                }
            }
            Err(cause) => {
                self.status = Status::Failed;
                self.buffer = BytesMut::new();
                warn!("{client} failed to decode the header, closing: {cause}");
                channel.close();
            }
        }
    }
}

impl EventListener<BytesMut, BytesMut> for HaproxyReceiveHandler {}

impl ListenerAdapter<BytesMut, BytesMut> for HaproxyReceiveHandler {
    async fn on_ready(&mut self, _channel: &mut Channel) -> io::Result<()> {
        // Every channel gets its own copy of the handler
        self.status = Status::Reading;
        self.buffer = BytesMut::new();
        Ok(())
    }

    async fn on_message_received(
        &mut self,
        channel: &mut Channel,
        message: BytesMut,
    ) -> io::Result<()> {
        match self.status {
            Status::Ready => channel.on_message_received(message),
            Status::Failed => {}
            Status::Reading => {
                self.buffer.unsplit(message);
                self.handle(channel);
            }
        }
        Ok(())
    }

    async fn on_channel_timeout(&mut self, channel: &mut Channel) -> io::Result<()> {
        match self.status {
            Status::Ready => channel.on_channel_timeout(),
            Status::Failed => {}
            Status::Reading => {
                warn!(
                    "{} timed out before the header was received, closing",
                    client(channel)
                );
                channel.close();
            }
        }
        Ok(())
    }

    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

fn client(channel: &Channel) -> String {
    channel
        .remote_address()
        .map_or_else(|| String::from("?"), |address| address.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::{EntityBuilder, HaproxyMessage};
    use crate::events::MessageSendEvent;
    use crate::handle::HaproxySendHandler;
    use libev::{DefaultSocketManagerBuilder, SocketManager};
    use std::io::Write;
    use std::net::{SocketAddr, TcpStream};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread;
    use std::time::Duration;

    const TIMEOUT: Duration = Duration::from_secs(5);

    struct TestHandler {
        callback: Sender<String>,
        header: Option<HaproxyMessage>,
        payload: Vec<u8>,
        received: Vec<u8>,
    }

    impl EventListener<BytesMut, BytesMut, MessageReceivedEvent> for TestHandler {
        async fn on_generic_event(
            &mut self,
            _channel: &mut Channel,
            event: Box<MessageReceivedEvent>,
        ) -> io::Result<()> {
            let message = event.message();
            let label = format!(
                "message {:?} {:?} {:?}",
                message.version(),
                message.remote_address(),
                message.local_address()
            );
            self.callback.send(label).ok();
            Ok(())
        }
    }

    impl ListenerAdapter<BytesMut, BytesMut, MessageReceivedEvent> for TestHandler {
        async fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
            self.callback.send(String::from("ready")).ok();
            if let Some(message) = self.header.take() {
                channel.send_event(Box::new(MessageSendEvent::new(message)))?;
            }
            if !self.payload.is_empty() {
                channel
                    .send_message(BytesMut::from(&self.payload[..]))
                    .await?;
            }
            Ok(())
        }

        async fn on_message_received(
            &mut self,
            _channel: &mut Channel,
            message: BytesMut,
        ) -> io::Result<()> {
            self.received.extend_from_slice(&message);
            if self.received.len() >= 4 {
                let received = String::from_utf8_lossy(&self.received).into_owned();
                self.callback.send(format!("data {received}")).ok();
                self.received.clear();
            }
            Ok(())
        }

        async fn on_channel_disconnect(&mut self, _channel: &mut Channel) -> io::Result<()> {
            self.callback.send(String::from("disconnect")).ok();
            Ok(())
        }

        async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
            channel.write(message)
        }
    }

    fn socket_accept_manager(timeout: Duration) -> (SocketManager, SocketAddr, Receiver<String>) {
        let (callback, events) = mpsc::channel();
        let manager = DefaultSocketManagerBuilder::new()
            .set_afk_timeout(timeout)
            .add_event_listener(HaproxyReceiveHandler::new())
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                header: None,
                payload: Vec::new(),
                received: Vec::new(),
            })
            .build()
            .unwrap();
        let address = manager.bind("127.0.0.1:0").unwrap();
        (manager, address, events)
    }

    fn next(events: &Receiver<String>) -> String {
        events.recv_timeout(TIMEOUT).unwrap()
    }

    #[test]
    fn send_handler() {
        let (_server, address, events) = socket_accept_manager(TIMEOUT);
        let message = EntityBuilder::stream_message(
            "192.0.2.1:56324".parse().unwrap(),
            "198.51.100.1:443".parse().unwrap(),
        );
        let (callback, client_events) = mpsc::channel();
        let client = DefaultSocketManagerBuilder::new()
            .add_event_listener(HaproxySendHandler::new())
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                header: Some(message.clone()),
                payload: b"ping".to_vec(),
                received: Vec::new(),
            })
            .build()
            .unwrap();
        client.connect(address).unwrap();
        assert_eq!(next(&client_events), "ready");
        assert_eq!(
            next(&events),
            "message V2 Some(Inet(192.0.2.1:56324)) Some(Inet(198.51.100.1:443))"
        );
        assert_eq!(next(&events), "ready");
        assert_eq!(next(&events), "data ping");
    }

    #[test]
    fn header_in_parts() {
        let (_server, address, events) = socket_accept_manager(TIMEOUT);
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(b"PROXY TCP6 2001:db8::1 ").unwrap();
        thread::sleep(Duration::from_millis(100));
        stream.write_all(b"2001:db8::2 1 2\r\npong").unwrap();
        assert_eq!(
            next(&events),
            "message V1 Some(Inet([2001:db8::1]:1)) Some(Inet([2001:db8::2]:2))"
        );
        assert_eq!(next(&events), "ready");
        assert_eq!(next(&events), "data pong");
        drop(stream);
        assert_eq!(next(&events), "disconnect");
    }

    #[test]
    fn no_header() {
        let (_server, address, events) = socket_accept_manager(TIMEOUT);
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        // The next listeners never get the channel ready
        assert_eq!(next(&events), "disconnect");
    }

    #[test]
    fn timeout() {
        let (_server, address, events) = socket_accept_manager(Duration::from_millis(200));
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(b"PROXY ").unwrap();
        assert_eq!(next(&events), "disconnect");
    }
}
