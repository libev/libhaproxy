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

use bytes::BytesMut;
use libev::entities::channel::concrete::ThreadChannel;
use libev::entities::channel::middleman::BufferedChannel;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::{DefaultSocketManagerBuilder, ManagerBase};
use libev_haproxy::entities::{EntityBuilder, HaproxyMessage};
use libev_haproxy::events::MessageSendEvent;
use libev_haproxy::handle::HaproxySendHandler;
use std::sync::{Arc, OnceLock};
use std::{env, io};

type Channel = BufferedChannel<BytesMut, BytesMut>;

type Thread = ThreadChannel<BytesMut, BytesMut>;

// Accepts the clients. Every channel uses its own clone of the listener, so it has to implement Clone
#[derive(Clone)]
struct ClientListener {
    server: String,
    // The channel to the server, set once the connection is established
    connection: Arc<OnceLock<Thread>>,
}

// This listener has no user defined events, so the default methods pass them all on
impl EventListener<BytesMut, BytesMut> for ClientListener {}

impl ListenerAdapter<BytesMut, BytesMut> for ClientListener {
    // Gets called once a client is connected, this opens a connection to the server for it
    async fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
        // Nothing is read from the client until the connection to the server is established
        channel.set_self_deafened(true);
        let client = channel
            .remote_address()
            .ok_or(io::ErrorKind::NotConnected)?;
        let proxy = channel.local_address().ok_or(io::ErrorKind::NotConnected)?;
        self.connection = Arc::default();

        // stream_message(...) creates a version 2 header with the address of the client and the address it connected to
        let server = ServerListener {
            message: EntityBuilder::stream_message(client, proxy),
            client: channel.thread_channel().clone(),
            connection: Arc::clone(&self.connection),
        };
        // The connection to the server runs on the same threads as the client
        let manager = DefaultSocketManagerBuilder::new()
            .set_socket_pool(channel.manager().socket_pool().clone())
            // The handler goes first, so it sends the header before the bytes of the client
            .add_event_listener(HaproxySendHandler::new())
            .add_event_listener(server)
            .build()?;

        let thread = channel.thread_channel().clone();
        manager
            .connect(self.server.as_str())?
            .on_error(move |error| {
                println!("Failed to connect to the server of {client}: {error}");
                thread.close().ok();
            });
        Ok(())
    }

    // Gets called for every message of the client, which is passed on to the server
    async fn on_message_received(
        &mut self,
        _channel: &mut Channel,
        message: BytesMut,
    ) -> io::Result<()> {
        // The client is only undeafened once the connection is set
        if let Some(server) = self.connection.get() {
            server.send_message(message).queue(|_| (), |_| ());
        }
        Ok(())
    }

    // Gets called once the client closes the connection, the connection to the server is closed too
    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        if let Some(server) = self.connection.get() {
            server.close().ok();
        }
        channel.on_channel_disconnect();
        Ok(())
    }

    // It handles every message sent by this listener, this one passes it on unchanged
    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

// Connects to the server for one client
#[derive(Clone)]
struct ServerListener {
    message: HaproxyMessage,
    client: Thread,
    connection: Arc<OnceLock<Thread>>,
}

impl EventListener<BytesMut, BytesMut> for ServerListener {}

impl ListenerAdapter<BytesMut, BytesMut> for ServerListener {
    // Gets called once the connection to the server is established
    async fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
        // The header has to be sent before any other message, the handler encodes and sends it
        channel.send_event(Box::new(MessageSendEvent::new(self.message.clone())))?;
        self.connection.set(channel.thread_channel().clone()).ok();
        // The client is read again, its bytes are sent after the header
        self.client.set_self_deafened(false)
    }

    // Gets called for every message of the server, which is passed on to the client
    async fn on_message_received(
        &mut self,
        _channel: &mut Channel,
        message: BytesMut,
    ) -> io::Result<()> {
        self.client.send_message(message).queue(|_| (), |_| ());
        Ok(())
    }

    // Gets called once the server closes the connection, the connection of the client is closed too
    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.client.close().ok();
        channel.on_channel_disconnect();
        Ok(())
    }

    // It handles every message sent by this listener, this one passes it on to the handler unchanged
    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

// Runs a load balancer for one server, which sends the address of every client to the server first:
//   cargo run --example load_balancer -- [address] [server]
//
// Start the server of the other example first, then connect through the load balancer:
//   cargo run --example client_address
//   curl http://127.0.0.1:8000
fn main() -> io::Result<()> {
    // The address to listen on and the address of the server can be provided from the command line
    let address = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("127.0.0.1:8000"));
    let server = env::args()
        .nth(2)
        .unwrap_or_else(|| String::from("127.0.0.1:8080"));

    // To start the socket manager, you have to use the DefaultSocketManagerBuilder
    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener(ClientListener {
            server,
            connection: Arc::default(),
        })
        // Once you're done configuring your socket manager, call build to start it
        .build()?;

    // bind(...) starts accepting the connections of the clients on the address
    println!(
        "Load balancer listening on address: {}",
        manager.bind(address)?
    );

    // The connections are handled on the thread pools. The main thread waits here until Enter is pressed
    io::stdin().read_line(&mut String::new())?;
    manager.shutdown();
    Ok(())
}
