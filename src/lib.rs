//! The `openshell-vault-bridge` library: an external OpenShell credential driver
//! backed by Vault.
//!
//! The binary in `src/main.rs` is a thin CLI over these modules, and the
//! integration test drives the same code over a real socket.

pub mod backend;
pub mod config;
pub mod crypto;
pub mod driver;
pub mod reference;
pub mod resolver;
pub mod server;
pub mod storage;
pub mod vault;

pub mod generated {
    pub mod credentials {
        pub mod v1 {
            tonic::include_proto!("openshell.credentials.v1");
        }
    }
    pub mod datamodel {
        pub mod v1 {
            tonic::include_proto!("openshell.datamodel.v1");
        }
    }
    pub mod extension {
        pub mod v1 {
            tonic::include_proto!("openshell.extension.v1");
        }
    }
}
