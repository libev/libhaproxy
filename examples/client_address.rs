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
use libev::entities::channel::middleman::BufferedChannel;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::{DefaultSocketManagerBuilder, ManagerBase};
use libev_haproxy::events::MessageReceivedEvent;
use libev_haproxy::handle::HaproxyReceiveHandler;
use std::time::Duration;
use std::{env, io};

type Channel = BufferedChannel<BytesMut, BytesMut>;

// Every channel uses its own clone of the listener, so it has to implement Clone
#[derive(Clone)]
struct ClientAddressExample {
    client: Option<String>,
}

// The events of libev-haproxy are user defined events of libev. This listener only handles MessageReceivedEvent,
// every other event is passed on to the next listener
impl EventListener<BytesMut, BytesMut, MessageReceivedEvent> for ClientAddressExample {
    // Gets called once for every channel, right before on_ready
    async fn on_generic_event(
        &mut self,
        _channel: &mut Channel,
        event: Box<MessageReceivedEvent>,
    ) -> io::Result<()> {
        let message = event.message();
        // The address is None for a health check of the load balancer, or an unknown protocol
        self.client = message.remote_address().map(ToString::to_string);
        println!(
            "Received header {:?} {:?} from {}",
            message.version(),
            message.protocol(),
            self.client.as_deref().unwrap_or("an unknown address")
        );
        Ok(())
    }
}

impl ListenerAdapter<BytesMut, BytesMut, MessageReceivedEvent> for ClientAddressExample {
    // Gets called for every message of the client, starting with the bytes that came after the header
    async fn on_message_received(
        &mut self,
        channel: &mut Channel,
        _message: BytesMut,
    ) -> io::Result<()> {
        let body = format!(
            "Your address is {}\n",
            self.client.as_deref().unwrap_or("unknown")
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        channel
            .send_message(BytesMut::from(response.as_bytes()))
            .await?;
        // The connection is closed after the response has been sent
        channel.close();
        Ok(())
    }

    // It handles every message sent by this listener, this one passes it on to the handler unchanged
    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

// Runs an HTTP server behind a load balancer that replies with the address of the client:
//   cargo run --example client_address -- [address]
//
// Try it with the other example, a load balancer that sends the header:
//   cargo run --example load_balancer
fn main() -> io::Result<()> {
    // The address to listen on can be provided from the command line
    let address = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("127.0.0.1:8080"));

    // To start the socket manager, you have to use the DefaultSocketManagerBuilder
    let manager = DefaultSocketManagerBuilder::new()
        // Closes a channel that stays idle for 10 seconds, also before its header is read
        .set_afk_timeout(Duration::from_secs(10))
        // The handler goes first, so it reads the header before your listener sees the channel
        .add_event_listener(HaproxyReceiveHandler::new())
        .add_event_listener(ClientAddressExample { client: None })
        // Once you're done configuring your socket manager, call build to start it
        .build()?;

    // bind(...) starts accepting the connections of the load balancer on the address
    println!("Server listening on address: {}", manager.bind(address)?);

    // The connections are handled on the thread pools. The main thread waits here until Enter is pressed
    io::stdin().read_line(&mut String::new())?;
    manager.shutdown();
    Ok(())
}
