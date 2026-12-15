//! An SSH-2 client with no socket and no platform: bytes in, bytes out.
//!
//! The transport is whatever the host provides. In a browser that is a Wayfarer
//! WTP stream to the relay; in the tests it is a `TcpStream`. The client never
//! learns which, which is why the same code is both the WASM module and the
//! interop test.

pub mod kex;
pub mod packet;
pub mod session;
pub mod wire;

pub use session::{Config, Session, State, CLIENT_VERSION};

#[cfg(feature = "wasm")]
mod facade {
    use wasm_bindgen::prelude::*;

    use crate::session::{Config, Session, State};

    /// What the JS glue drives. Every method is non-blocking; the host pumps bytes.
    #[wasm_bindgen]
    pub struct WebSsh {
        session: Session,
    }

    #[wasm_bindgen]
    impl WebSsh {
        #[wasm_bindgen(constructor)]
        pub fn new(
            user: String,
            password: String,
            term: String,
            cols: u32,
            rows: u32,
            command: Option<String>,
        ) -> WebSsh {
            WebSsh {
                session: Session::new(Config {
                    user,
                    password,
                    term,
                    cols,
                    rows,
                    command,
                }),
            }
        }

        /// Bytes from the transport.
        pub fn feed(&mut self, bytes: &[u8]) {
            self.session.feed(bytes);
        }

        /// Wire bytes for the transport.
        pub fn take_out(&mut self) -> Vec<u8> {
            self.session.take_out()
        }

        /// Terminal bytes for the screen.
        pub fn take_screen(&mut self) -> Vec<u8> {
            self.session.take_screen()
        }

        pub fn input(&mut self, bytes: &[u8]) {
            self.session.user_input(bytes);
        }

        pub fn resize(&mut self, cols: u32, rows: u32) {
            self.session.resize(cols, rows);
        }

        /// `banner`, `kex`, `service`, `auth`, `open` or `closed`.
        pub fn state(&self) -> String {
            match self.session.state() {
                State::Banner => "banner",
                State::Kex => "kex",
                State::Service => "service",
                State::Auth => "auth",
                State::Open => "open",
                State::Closed => "closed",
            }
            .to_string()
        }

        /// `SHA256:…` of the host key, once the exchange has verified it.
        pub fn fingerprint(&self) -> Option<String> {
            self.session.host_key_fingerprint()
        }

        pub fn close_reason(&self) -> Option<String> {
            self.session.close_reason().map(str::to_string)
        }

        pub fn exit_status(&self) -> Option<i32> {
            self.session.exit_status()
        }
    }
}

#[cfg(feature = "wasm")]
pub use facade::WebSsh;
