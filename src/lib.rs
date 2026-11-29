//! # windows-wfp — Windows Filtering Platform (WFP) Wrapper
//!
//! Safe Rust wrapper around Windows Filtering Platform APIs.
//!
//! This crate provides a high-level, memory-safe interface to the Windows Filtering Platform (WFP),
//! the kernel-level firewall API in Windows. It handles all the complex FFI interactions, memory
//! management, and path conversions required for WFP to work correctly.
//!
//! ## Features
//!
//! - **WFP Engine Management** - RAII-based session lifecycle with automatic cleanup
//! - **Provider & Sublayer** - Registration of custom firewall provider with high priority
//! - **Filter Creation** - Builder-pattern filter rules with automatic DOS-to-NT path conversion
//! - **Event Subscription** - Real-time monitoring of network events (learning mode)
//! - **Memory Safety** - All Windows handles managed with RAII, minimal unsafe code
//!
//! ## Quick Start
//!
//! ```no_run
//! use windows_wfp::{WfpEngine, FilterBuilder, FilterRule, Direction, Action, FilterWeight, initialize_wfp};
//!
//! // Open WFP engine (requires Administrator)
//! let engine = WfpEngine::new()?;
//!
//! // Register provider and sublayer
//! initialize_wfp(&engine)?;
//!
//! // Block an application
//! let rule = FilterRule::new("Block curl", Direction::Outbound, Action::Block)
//!     .with_weight(FilterWeight::UserBlock)
//!     .with_app_path(r"C:\Windows\System32\curl.exe");
//!
//! let filter = FilterBuilder::add_filter(&engine, &rule)?;
//!
//! // curl.exe is now blocked at kernel level, over IPv4 and IPv6!
//!
//! // Clean up
//! FilterBuilder::delete_filter(&engine, &filter)?;
//! # Ok::<(), windows_wfp::WfpError>(())
//! ```
//!
//! ## Path Conversion
//!
//! **CRITICAL**: WFP operates at the Windows kernel level and requires NT kernel paths.
//! This crate automatically converts DOS paths to NT kernel format:
//!
//! - **DOS path**: `C:\Windows\System32\curl.exe` (what you provide)
//! - **NT kernel path**: `\device\harddiskvolume4\windows\system32\curl.exe` (what WFP needs)
//!
//! Without this conversion, filters would be added successfully but would **never match**
//! any traffic. This crate handles the conversion automatically using `FwpmGetAppIdFromFileName0`.
//!
//! ## Event Monitoring
//!
//! Subscribe to network events for learning mode:
//!
//! ```no_run
//! use windows_wfp::WfpEventSubscription;
//!
//! let subscription = WfpEventSubscription::new()?;
//!
//! loop {
//!     match subscription.try_recv() {
//!         Ok(event) => {
//!             println!("Event: {:?}", event.event_type);
//!             println!("App: {:?}", event.app_path);
//!         }
//!         Err(std::sync::mpsc::TryRecvError::Empty) => {
//!             std::thread::sleep(std::time::Duration::from_millis(100));
//!         }
//!         Err(_) => break,
//!     }
//! }
//! # Ok::<(), windows_wfp::WfpError>(())
//! ```

mod app_id;
pub mod condition;
pub mod constants;
pub mod engine;
pub mod errors;
pub mod events;
pub mod filter;
pub mod filter_builder;
pub mod filter_enum;
pub mod layer;
pub mod provider;
pub mod transaction;

// Re-exports
pub use condition::{IpAddrMask, Protocol};
pub use constants::*;
pub use engine::{WfpConfig, WfpEngine};
pub use errors::{WfpError, WfpResult};
pub use events::{NetworkEvent, NetworkEventType, WfpEventSubscription};
pub use filter::{Action, Direction, FilterRule};
pub use filter_builder::{FilterBuilder, FilterHandle};
pub use filter_enum::{FilterAction, FilterEnumerator, FilterInfo};
pub use layer::FilterWeight;
pub use provider::{initialize_wfp, WfpProvider, WfpSublayer};
pub use transaction::WfpTransaction;

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Mutex, MutexGuard};

    static WFP_SESSION_LOCK: Mutex<()> = Mutex::new(());

    /// Serialize tests that register the provider/sublayer
    ///
    /// Provider and sublayer use fixed GUIDs and belong to the dynamic session that registered
    /// them. If two tests ran in parallel, the second would get `ALREADY_EXISTS` (tolerated) and
    /// then fail to add filters with `FWP_E_WRONG_SESSION`. Declare the guard before the engine
    /// so it is released after the session is closed.
    pub(crate) fn serialize_wfp_sessions() -> MutexGuard<'static, ()> {
        WFP_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }
}
