// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Trace context for propagating trace information

use super::event::TraceId;

/// Trace context for a connection or operation
#[derive(Debug, Clone)]
pub struct TraceContext {
    /// Unique trace identifier
    #[allow(dead_code)]
    pub trace_id: TraceId,
    /// Start time of the trace
    #[allow(dead_code)]
    pub start_time: u64,
    /// Trace flags
    pub flags: TraceFlags,
}

/// Flags controlling trace behavior
#[derive(Debug, Clone, Copy, Default)]
pub struct TraceFlags {
    /// Whether this trace is being sampled
    pub sampled: bool,
    /// Debug mode for verbose tracing
    #[allow(dead_code)]
    pub debug: bool,
    /// Whether trace was initiated by application
    #[allow(dead_code)]
    pub app_initiated: bool,
}

impl TraceContext {
    /// Create a new trace context
    pub fn new(trace_id: TraceId) -> Self {
        Self {
            trace_id,
            start_time: crate::tracing::timestamp_now(),
            flags: TraceFlags::default(),
        }
    }

    /// Create a new trace context with flags
    #[allow(dead_code)]
    pub fn with_flags(trace_id: TraceId, flags: TraceFlags) -> Self {
        Self {
            trace_id,
            start_time: crate::tracing::timestamp_now(),
            flags,
        }
    }

    /// Get the trace ID
    #[allow(dead_code)]
    pub fn trace_id(&self) -> TraceId {
        self.trace_id
    }

    /// Check if trace is being sampled
    #[allow(dead_code)]
    pub(super) fn is_sampled(&self) -> bool {
        self.flags.sampled
    }

    /// Enable sampling for this trace
    #[allow(dead_code)]
    pub(super) fn enable_sampling(&mut self) {
        self.flags.sampled = true;
    }

    // Removed unused elapsed()
}

impl Default for TraceContext {
    fn default() -> Self {
        Self::new(TraceId::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trace_context() {
        let trace_id = TraceId::new();
        let mut context = TraceContext::new(trace_id);

        assert_eq!(context.trace_id(), trace_id);
        assert!(!context.is_sampled());

        context.enable_sampling();
        assert!(context.is_sampled());
    }

    #[test]
    fn test_trace_flags() {
        let flags = TraceFlags {
            sampled: true,
            debug: false,
            app_initiated: true,
        };

        let trace_id = TraceId::new();
        let context = TraceContext::with_flags(trace_id, flags);

        assert!(context.is_sampled());
        assert!(context.flags.app_initiated);
        assert!(!context.flags.debug);
    }

    #[test]
    fn default_context_uses_default_trace_id_and_unsampled_flags() {
        let context = TraceContext::default();
        assert_eq!(context.trace_id(), TraceId::default());
        assert!(!context.flags.sampled);
        assert!(!context.flags.debug);
        assert!(!context.flags.app_initiated);
    }

    #[test]
    fn trace_flags_default_disables_all_flags() {
        let flags = TraceFlags::default();
        assert!(!flags.sampled);
        assert!(!flags.debug);
        assert!(!flags.app_initiated);
    }

    #[test]
    fn with_flags_preserves_all_flag_values() {
        let flags = TraceFlags {
            sampled: false,
            debug: true,
            app_initiated: true,
        };
        let context = TraceContext::with_flags(TraceId::new(), flags);

        assert!(!context.is_sampled());
        assert!(context.flags.debug);
        assert!(context.flags.app_initiated);
    }

    #[test]
    fn enable_sampling_is_idempotent_and_preserves_other_flags() {
        let mut context = TraceContext::with_flags(
            TraceId::new(),
            TraceFlags {
                sampled: false,
                debug: true,
                app_initiated: true,
            },
        );

        context.enable_sampling();
        context.enable_sampling();

        assert!(context.is_sampled());
        assert!(context.flags.debug);
        assert!(context.flags.app_initiated);
    }

    #[test]
    fn context_clone_preserves_trace_id_start_time_and_flags() {
        let context = TraceContext::with_flags(
            TraceId::new(),
            TraceFlags {
                sampled: true,
                debug: true,
                app_initiated: false,
            },
        );
        let cloned = context.clone();

        assert_eq!(cloned.trace_id(), context.trace_id());
        assert_eq!(cloned.start_time, context.start_time);
        assert_eq!(cloned.flags.sampled, context.flags.sampled);
        assert_eq!(cloned.flags.debug, context.flags.debug);
        assert_eq!(cloned.flags.app_initiated, context.flags.app_initiated);
    }

    #[test]
    fn debug_output_includes_trace_context_fields() {
        let context = TraceContext::default();
        let debug = format!("{context:?}");
        assert!(debug.contains("TraceContext"));
        assert!(debug.contains("trace_id"));
        assert!(debug.contains("start_time"));
        assert!(debug.contains("flags"));
    }
}
