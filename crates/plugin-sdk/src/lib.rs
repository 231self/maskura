//! Rust bindings for the versioned Maskura WebAssembly plugin contract.
//!
//! Transformer plugins implement [`Guest`] and call [`export_plugin!`].
//! Whole-object plugins implement [`ObjectGuest`] and call
//! [`export_object_plugin!`]. The WIT in this crate is the canonical contract
//! consumed by both plugins and Maskura's host runtime.

extern crate self as maskura_plugin_sdk;

#[doc(hidden)]
pub mod bindings {
    wit_bindgen::generate!({
        world: "transformer",
        path: "wit",
        pub_export_macro: true,
        export_macro_name: "export_plugin",
        default_bindings_module: "maskura_plugin_sdk::bindings",
    });
}

#[doc(hidden)]
pub mod object_bindings {
    // Generated WIT bindings expose positional lowering helpers; keep the
    // macro-expanded contract free of hand-lint noise.
    #![allow(
        clippy::too_many_arguments,
        clippy::type_complexity,
        clippy::needless_borrows_for_generic_args
    )]

    wit_bindgen::generate!({
        world: "object-transformer",
        path: "wit",
        pub_export_macro: true,
        export_macro_name: "export_object_plugin",
        default_bindings_module: "maskura_plugin_sdk::object_bindings",
    });
}

pub use bindings::{Context, Decision, Guest, Operation, export_plugin};
pub use object_bindings::{
    Context as ObjectContext, Operation as ObjectOperation, export_object_plugin,
};
// The object world's guest trait is also named `Guest` in its bindings
// module; expose it under a distinct name so one crate can serve both.
pub use object_bindings::Guest as ObjectGuest;
