//! Leaf client crate for `tech.moins.Ouro.Privileged1`, the R19 confirmation mint contract,
//! and the hostile-input-safe `console::console_command` builder (CORE-009, ruling R16).
//!
//! # Compile-time safety guarantees (`compile_fail` doctests + positive twins, CORE-009d)
//!
//! ## Struct literals are forbidden (private fields)
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use std::time::Instant;
//! use ouro_privileged_client::confirm::{Confirmed, PlanTarget, Strength};
//! fn forge(target: PlanTarget) -> Confirmed<PlanTarget> {
//!     Confirmed {
//!         target,
//!         met: Strength::Click,
//!         minted: Instant::now(),
//!         confirmation_text: String::new(),
//!     }
//! }
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use std::time::Instant;
//! use ouro_privileged_client::confirm::{GestureKind, UserGesture};
//! let _g = UserGesture {
//!     kind: GestureKind::Click,
//!     typed: None,
//!     root_shell_ack: false,
//!     created: Instant::now(),
//! };
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::ConfirmRule;
//! use ouro_privileged_client::confirm::PlanTarget;
//! let _t = PlanTarget {
//!     plan_id: String::new(),
//!     digest: String::new(),
//!     confirm: ConfirmRule::Click,
//!     op_count: 0,
//!     action_timeout_s: 0,
//! };
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use std::time::Duration;
//! use ouro_privileged_client::confirm::ConfirmLimits;
//! let _l = ConfirmLimits {
//!     gesture_max_age: Duration::from_secs(1),
//!     token_max_age: Duration::from_secs(1),
//! };
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! ## `PlanReply` cannot be forged outside the crate (`from_wire` is crate-private)
//!
//! ```compile_fail
//! use ouro_privileged_client::PlanReply;
//! let _ = PlanReply::from_wire;
//! ```
//!
//! Positive twin (valid API usage):
//!
//! ```no_run
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::ConfirmLimits;
//! let _limits = ConfirmLimits::load()?;
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Tokens and gestures are neither `Clone` nor `Default`
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::ConfirmedIntent;
//! fn clone_it(tok: ConfirmedIntent) -> ConfirmedIntent {
//!     tok.clone()
//! }
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::ConfirmedIntent;
//! let _tok = ConfirmedIntent::default();
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::ConfirmLimits;
//! let _lim = ConfirmLimits::default();
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::UserGesture;
//! fn clone_gesture(g: UserGesture) -> UserGesture {
//!     g.clone()
//! }
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::UserGesture;
//! let _g = UserGesture::default();
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! Positive twin (`ConfirmLimits` is `Copy`, `ConfirmedIntent` is moved once):
//!
//! ```no_run
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::{ConfirmLimits, ConfirmedIntent};
//! fn take_once(tok: ConfirmedIntent, lim: ConfirmLimits) -> (ConfirmedIntent, ConfirmLimits) {
//!     let lim2 = lim;
//!     (tok, lim2)
//! }
//! # }
//! ```
//!
//! ## Single use: cannot reuse `ConfirmedIntent` after `Client::apply` consumes it
//!
//! ```compile_fail
//! # #[cfg(feature = "client")] {
//! use ouro_privileged_client::Client;
//! use ouro_privileged_client::confirm::{ConfirmLimits, ConfirmedIntent};
//! fn apply_twice(c: &Client, tok: ConfirmedIntent, lim: &ConfirmLimits) {
//!     let _ = c.apply(tok, lim, |_| {});
//!     let _ = c.apply(tok, lim, |_| {});
//! }
//! # }
//! # #[cfg(not(feature = "client"))]
//! # compile_error!("client disabled");
//! ```
//!
//! Positive twin (single `Client::apply` call compiles):
//!
//! ```no_run
//! # #[cfg(feature = "client")] {
//! use ouro_privileged_client::Client;
//! use ouro_privileged_client::confirm::{ConfirmLimits, ConfirmedIntent};
//! fn apply_once(c: &Client, tok: ConfirmedIntent, lim: &ConfirmLimits) {
//!     let _ = c.apply(tok, lim, |_| {});
//! }
//! # }
//! ```
//!
//! ## `Confirmed::mint` requires `ConfirmTarget` and accepts no requirement argument
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::{ConfirmLimits, Confirmed, UserGesture};
//! fn mint_unit(g: UserGesture, lim: &ConfirmLimits) {
//!     let _ = Confirmed::mint((), g, lim);
//! }
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::{
//!     ConfirmLimits, ConfirmTarget, Confirmed, Requirement, UserGesture,
//! };
//! #[derive(PartialEq)]
//! struct T;
//! impl ConfirmTarget for T {
//!     fn requirement(&self) -> Requirement { Requirement::Click }
//! }
//! fn mint_with_req(g: UserGesture, lim: &ConfirmLimits) {
//!     let _ = Confirmed::mint(T, g, lim, Requirement::Click);
//! }
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! Positive twin (`Confirmed::mint` with a `ConfirmTarget` and 3 args compiles):
//!
//! ```no_run
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::confirm::{
//!     ConfirmLimits, ConfirmTarget, Confirmed, Requirement, UserGesture,
//! };
//! #[derive(PartialEq)]
//! struct T;
//! impl ConfirmTarget for T {
//!     fn requirement(&self) -> Requirement { Requirement::Click }
//! }
//! fn mint_valid(g: UserGesture, lim: &ConfirmLimits) {
//!     let _ = Confirmed::mint(T, g, lim);
//! }
//! # }
//! ```
//!
//! ## `ConfirmedIntent` cannot be re-bound (`PlanTarget` is not a `ClickTarget`)
//!
//! ```compile_fail
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::PlanReply;
//! use ouro_privileged_client::confirm::{ConfirmLimits, ConfirmedIntent};
//! fn rebind(intent: ConfirmedIntent, plan: &PlanReply, lim: &ConfirmLimits) {
//!     let _ = intent.into_plan_intent(plan, lim);
//! }
//! # }
//! # #[cfg(not(feature = "confirm"))]
//! # compile_error!("confirm disabled");
//! ```
//!
//! Positive twin (`ClickTarget` converts once via `into_plan_intent`):
//!
//! ```no_run
//! # #[cfg(feature = "confirm")] {
//! use ouro_privileged_client::PlanReply;
//! use ouro_privileged_client::confirm::{
//!     ClickTarget, ConfirmLimits, ConfirmTarget, Confirmed, Requirement,
//! };
//! #[derive(PartialEq)]
//! struct PowerClick;
//! impl ConfirmTarget for PowerClick {
//!     fn requirement(&self) -> Requirement { Requirement::Click }
//! }
//! impl ClickTarget for PowerClick {
//!     fn matches_plan(&self, plan: &PlanReply) -> bool { plan.recipe() == "power-plan" }
//! }
//! fn convert_once(tok: Confirmed<PowerClick>, plan: &PlanReply, lim: &ConfirmLimits) {
//!     let _ = tok.into_plan_intent(plan, lim);
//! }
//! # }
//! ```

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(not(target_os = "linux"))]
compile_error!("ouro-privileged-client supports Linux only (CORE-009)");

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
mod codec;
#[cfg(feature = "confirm")]
pub mod confirm;
#[cfg(feature = "confirm")]
pub mod console;
mod wire;

#[cfg(feature = "client")]
pub use client::{Client, ClientConfig, ClientError, Start};
pub use wire::{
    ConfirmRule, INTROSPECTION_XML, JobState, JobStatus, PRIVILEGED_BUS_NAME, PRIVILEGED_IFACE,
    PRIVILEGED_PATH, ParamValue, PlanReply, Privileged1Error, ProgressEvent, READ_ONLY_MEMBERS,
    RecipeInfoWire, RiskTier, TxSummaryWire,
};
