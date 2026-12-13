# libhaproxy

This open source library is intended for reading and writing the
[PROXY protocol](https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt) header of haproxy with
[libev](https://github.com/libev/libev). It provides event based functionality to get the address of the client behind
a load balancer, or to send it to a server, without changing the rest of your application.

## Overview

The core concepts of libhaproxy have been developed to make use with load balancers easy, on both sides of the
connection:

1. Interaction  
    Providing `HaproxyReceiveHandler` to read the header on a server behind a load balancer, and `HaproxySendHandler`
    to send it to a server.
2. Event System  
    Providing simplified events for the header, to respond to the address of the client before any other message
    without much hassle.
3. Entities  
    Easy to use `EntityBuilder` to create the message of every protocol, version 1 and 2, with the options (TLVs) of
    version 2 decoded for you.

You can learn more by referencing our [documentation](https://docs.rs/libev-haproxy).

## Installation

This library is available on crates.io. The latest version is always shown in the
[GitHub Release](https://github.com/libev/libhaproxy/releases/latest).

```toml
[dependencies]
libev-haproxy = "$VERSION" # replace $VERSION with the latest version
libev = "0.12" # required for the SocketManager the handlers are added to
bytes = "1" # required for the BytesMut messages received and sent by the listeners
```

The minimum Rust version supported by libhaproxy is **Rust 1.86**.

## Examples

We provide a [server](examples/client_address.rs) and a [load balancer](examples/load_balancer.rs) as examples to
introduce you to libhaproxy. Here are some possible use-cases:

### Server

Simply accepting the connections of a load balancer and printing the address of each client:

```rust
fn main() -> io::Result<()> {
    // The handler goes first, so it reads the header before your listener sees the channel
    let manager = DefaultSocketManagerBuilder::new()
        .set_afk_timeout(Duration::from_secs(10)) // closes a channel that sends no header in time
        .add_event_listener(HaproxyReceiveHandler::new())
        .add_event_listener(HttpServer) // gets on_ready once the header is read
        .build()?;
    println!("Server listening on address: {}", manager.bind("0.0.0.0:8080")?);

    // The connections are handled on the thread pools, so the main thread can wait here until Enter is pressed
    io::stdin().read_line(&mut String::new())?;
    manager.shutdown();
    Ok(())
}
```

A channel that does not start with a valid header is closed, and so is a channel that stays idle longer than the
AFK timeout before its header is read. Your listeners never see either of them.

> [!IMPORTANT]
> The header is sent by the other side of the connection, so a client that connects to your server directly could send
> any address it wants. Only accept connections from your load balancer, for example with a firewall.

### Client

Connecting to a server and sending the address of a client first, as a load balancer does:

```rust
#[derive(Clone)]
struct HttpClient {
    client: SocketAddr,
    server: SocketAddr,
}

impl EventListener<BytesMut, BytesMut> for HttpClient {}

impl ListenerAdapter<BytesMut, BytesMut> for HttpClient {
    // Gets called once the connection to the server is established
    async fn on_ready(&mut self, channel: &mut BufferedChannel<BytesMut, BytesMut>) -> io::Result<()> {
        // The header has to be sent before any other message
        let message = EntityBuilder::stream_message(self.client, self.server);
        channel.send_event(Box::new(MessageSendEvent::new(message)))?;
        channel.send_message(BytesMut::from(&b"GET / HTTP/1.1\r\n\r\n"[..])).complete()
    }

    async fn on_message_received(&mut self, _channel: &mut BufferedChannel<BytesMut, BytesMut>, message: BytesMut) -> io::Result<()> {
        println!("[reply] {}", String::from_utf8_lossy(&message));
        Ok(())
    }

    async fn write(&mut self, channel: &mut BufferedChannel<BytesMut, BytesMut>, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

fn main() -> io::Result<()> {
    let client = HttpClient {
        client: "192.0.2.1:56324".parse().unwrap(),
        server: "198.51.100.1:8080".parse().unwrap(),
    };

    // The handler goes first, so it sends the header before the messages of your listener
    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener(HaproxySendHandler::new())
        .add_event_listener(client)
        .build()?;
    manager.connect("198.51.100.1:8080")?.get()?;
    Ok(())
}
```

Every message of `EntityBuilder` uses version 2 by default. Use `set_version(HaproxyVersion::V1)` for a server that
only reads the text header of version 1:

```rust
let message = EntityBuilder::stream_message(client, server).set_version(HaproxyVersion::V1)?;
```

## Using Events

The handlers use a number of events to pass the message on to your listeners, or to receive it from them:

* `MessageReceivedEvent` - Fired by `HaproxyReceiveHandler` once the header is read, with the message holding the
  version, the command, the protocol, the addresses and the options
* `MessageSendEvent` - Sent by your listener with `send_event`, `HaproxySendHandler` sends its message as the header

For every channel, `MessageReceivedEvent` is fired exactly once, right before `on_ready`. Every message received after
it is the data of the client, starting with the bytes that came in the same packet as the header.

Since the handler fires a single event, your listener can name its type as the third parameter of `EventListener`.
It then receives `MessageReceivedEvent` without a downcast, and every other event is passed on to the next listener:

```rust
impl EventListener<BytesMut, BytesMut, MessageReceivedEvent> for HttpServer {
    async fn on_generic_event(
        &mut self,
        _channel: &mut BufferedChannel<BytesMut, BytesMut>,
        event: Box<MessageReceivedEvent>,
    ) -> io::Result<()> {
        // The address is None for a health check of the load balancer, or an unknown protocol
        if let Some(address) = event.message().remote_address() {
            println!("Client connected from {address}");
        }
        Ok(())
    }
}

impl ListenerAdapter<BytesMut, BytesMut, MessageReceivedEvent> for HttpServer {
    // ...
}
```

## libev

libhaproxy is an extension of [libev](https://github.com/libev/libev) and does not open any sockets on its own. The
`HaproxyReceiveHandler` and the `HaproxySendHandler` are event listeners of libev, which read or write the header
before your listeners receive or send any other message. Everything else, like connecting, binding, threads and
timeouts, is handled by the `SocketManager` of libev. You can learn more by referencing its
[documentation](https://docs.rs/libev).

## Contributing to libhaproxy

If you want to contribute to libhaproxy, make sure to base your branch off of our **master** branch (or a
feature-branch) and create your PR into that **same** branch.

Please follow our [Contributing Guidelines](https://github.com/libev/libhaproxy/blob/master/.github/CONTRIBUTING.md).
