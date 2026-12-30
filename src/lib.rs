pub mod client_mode;
pub mod crypto;
pub mod local_net;
pub mod server;
pub mod ui;
pub mod updater;
pub mod upnp;
pub mod vault;
pub mod win_drag;

/// Zero-dependency Python 3 client & CLI (`cloumalib.py`) embedded directly into the Cloudmaker binary.
pub const EMBEDDED_PYTHON_CLIENT: &str = include_str!("../client/cloumalib.py");
