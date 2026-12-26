//! Cross-platform process signal management and graceful shutdown.
//!
//! Public entry point for subscriptions and OS backends. Backends implement a
//! tiny counter + wake primitive; `manager.zig` owns dispatch and safety.

pub const manager = @import("manager.zig");
pub const types = backends.types;
pub const backends = @import("backends/root.zig");

pub const Kind = types.Kind;
pub const Event = types.Event;
pub const Mask = types.Mask;
pub const supported = types.supported;
pub const Error = manager.Error;
pub const NotifyFn = manager.NotifyFn;
pub const Subscription = manager.Subscription;
pub const register = manager.register;

test {
    _ = manager;
    _ = types;
    _ = backends;
}
