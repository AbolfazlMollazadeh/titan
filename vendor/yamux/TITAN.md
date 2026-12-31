This is yamux 0.14.1 from crates.io (<https://github.com/libp2p/rust-yamux>, Apache-2.0 OR MIT,
copyright Parity Technologies) without its tests and examples.

One change, in `src/connection/stream/flow_control.rs`, marked with `TITAN`: receive windows
below 8 MiB grow when half of them was used within six round trips instead of two. The frames
on the wire are the same, so it works with every other yamux.
