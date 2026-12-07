// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The matchers a gateway screens with, and the handle that replaces them
//! while it runs.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use honeyhook_core::{Limits, Matcher, MatcherError, Passes, Registry};

/// The matchers in force: one over every tenant's tokens, and optionally one
/// per tenant.
///
/// A request that names a tenant with a matcher of its own is checked against
/// that tenant's tokens only. Every other request is checked against all
/// tokens.
#[derive(Debug)]
pub struct MatcherSet {
    all: Matcher,
    tenants: HashMap<String, Matcher>,
}

impl MatcherSet {
    /// A set with one matcher for every request. Compile it with
    /// [`Matcher::for_registry`], so that it holds every tenant's tokens.
    pub fn new(all: Matcher) -> Self {
        Self {
            all,
            tenants: HashMap::new(),
        }
    }

    /// Adds the matcher for one tenant, usually from [`Matcher::for_tenant`].
    pub fn with_tenant(mut self, tenant: impl Into<String>, matcher: Matcher) -> Self {
        self.tenants.insert(tenant.into(), matcher);
        self
    }

    /// Compiles the matcher over all tokens and one for each tenant in the
    /// registry, all with the same passes and limits.
    pub fn from_registry(
        registry: &Registry,
        passes: Passes,
        limits: Limits,
    ) -> Result<Self, MatcherError> {
        let configure = |matcher: Matcher| matcher.with_passes(passes).with_limits(limits);
        let mut set = Self::new(configure(Matcher::for_registry(registry)?));
        for tenant in registry.tenants() {
            let matcher = configure(Matcher::for_tenant(registry, tenant)?);
            set.tenants.insert(tenant.to_owned(), matcher);
        }
        Ok(set)
    }

    /// The matcher for a request: the tenant's own if `tenant` names one that
    /// has a matcher, otherwise the one over every tenant's tokens.
    pub fn matcher_for(&self, tenant: Option<&str>) -> &Matcher {
        tenant
            .and_then(|tenant| self.tenants.get(tenant))
            .unwrap_or(&self.all)
    }

    /// The matcher over every tenant's tokens.
    pub fn all(&self) -> &Matcher {
        &self.all
    }

    /// Whether `tenant` has a matcher of its own.
    pub fn has_tenant(&self, tenant: &str) -> bool {
        self.tenants.contains_key(tenant)
    }
}

/// A shared, replaceable [`MatcherSet`]. Clones refer to the same set.
///
/// Give one clone to the [`ScreenLayer`](crate::ScreenLayer) and keep another
/// to load new tokens while the gateway runs:
///
/// ```
/// use honeyhook_core::{Limits, Passes, Registry};
/// use honeyhook_gateway::{MatcherHandle, MatcherSet};
///
/// let load = |tokens: &str| {
///     let registry = Registry::from_token_list(tokens)?;
///     MatcherSet::from_registry(&registry, Passes::ALL, Limits::default())
///         .map_err(Box::<dyn std::error::Error>::from)
/// };
/// let handle = MatcherHandle::new(load("hh9f2c61d07ab34e5c8a1f6b3d")?);
/// // Later, when the tokens file has changed:
/// handle.replace(load("hh9f2c61d07ab34e5c8a1f6b3d\nhh0a1b2c3d4e5f60718293a4b5")?);
/// assert_eq!(handle.current().all().token_count(), 2);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct MatcherHandle {
    current: Arc<RwLock<Arc<MatcherSet>>>,
}

impl MatcherHandle {
    /// A handle that starts with `set`.
    pub fn new(set: MatcherSet) -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(set))),
        }
    }

    /// Puts `set` in force for every request that starts from now on. A
    /// request already being screened finishes on the set it started with;
    /// the old set is freed when the last such request is done.
    pub fn replace(&self, set: MatcherSet) {
        let set = Arc::new(set);
        // The lock is held only to swap one pointer, and nothing can panic
        // while holding it, so a poisoned lock still holds a good value.
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        *current = set;
    }

    /// The set in force now.
    pub fn current(&self) -> Arc<MatcherSet> {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&current)
    }
}
