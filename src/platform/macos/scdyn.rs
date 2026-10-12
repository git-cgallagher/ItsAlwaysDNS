//! Supplemental per-domain resolvers published in the SystemConfiguration dynamic store.
//!
//! One DNS-only service key (`State:/Network/Service/com.itsalwaysdns/DNS`) with
//! `SupplementalMatchDomains`, `ServerAddresses = [127.0.0.1]`, `ServerPort` and
//! `InterfaceName = "*"` (so interface-scoped lookups get it too, unlike /etc/resolver). It is
//! added as a *temporary* value: configd removes it automatically when our session ends, so a
//! crashed daemon never leaves resolvers pointing at a dead port.

use std::net::IpAddr;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use parking_lot::Mutex;
use system_configuration_sys::dynamic_store::{
    SCDynamicStoreAddTemporaryValue, SCDynamicStoreCopyValue, SCDynamicStoreCreate, SCDynamicStoreRef,
    SCDynamicStoreRemoveValue,
};

use crate::platform::{InterceptPlan, Interceptor};

pub const KEY: &str = "State:/Network/Service/com.itsalwaysdns/DNS";

struct Store(SCDynamicStoreRef);
// SCDynamicStore sessions without a run loop source may be used from any thread.
unsafe impl Send for Store {}
unsafe impl Sync for Store {}

static STORE: Mutex<Option<Store>> = Mutex::new(None);

fn with_store<T>(f: impl FnOnce(SCDynamicStoreRef) -> T) -> anyhow::Result<T> {
    let mut guard = STORE.lock();
    if guard.is_none() {
        let name = CFString::new("ItsAlwaysDNS");
        let store =
            unsafe { SCDynamicStoreCreate(std::ptr::null(), name.as_concrete_TypeRef(), None, std::ptr::null_mut()) };
        if store.is_null() {
            anyhow::bail!("cannot open the SystemConfiguration dynamic store");
        }
        *guard = Some(Store(store));
    }
    Ok(f(guard.as_ref().unwrap().0))
}

fn key_exists(store: SCDynamicStoreRef) -> bool {
    let key = CFString::new(KEY);
    let v = unsafe { SCDynamicStoreCopyValue(store, key.as_concrete_TypeRef()) };
    if v.is_null() {
        return false;
    }
    unsafe { core_foundation::base::CFRelease(v) };
    true
}

#[derive(Debug, Clone, PartialEq)]
struct Applied {
    domains: Vec<String>,
    servers: Vec<IpAddr>,
    port: u16,
}

pub struct SupplementalInterceptor {
    applied: Mutex<Option<Applied>>,
}

impl SupplementalInterceptor {
    pub fn new() -> anyhow::Result<SupplementalInterceptor> {
        Ok(SupplementalInterceptor { applied: Mutex::new(None) })
    }

    fn wanted(plan: &InterceptPlan) -> anyhow::Result<Applied> {
        let v4 = plan.listen_v4().ok_or_else(|| anyhow::anyhow!("supplemental mode needs a 127.0.0.1 listener"))?;
        let mut servers = vec![v4.ip()];
        if let Some(v6) = plan.listen_v6().filter(|a| a.port() == v4.port()) {
            servers.push(v6.ip());
        }
        Ok(Applied { domains: plan.domains.clone(), servers, port: v4.port() })
    }
}

impl Interceptor for SupplementalInterceptor {
    fn name(&self) -> &'static str {
        "supplemental"
    }

    fn apply(&self, plan: &InterceptPlan) -> anyhow::Result<()> {
        let want = Self::wanted(plan)?;
        let servers: Vec<CFString> = want.servers.iter().map(|ip| CFString::new(&ip.to_string())).collect();
        let domains: Vec<CFString> = want.domains.iter().map(|d| CFString::new(d)).collect();
        let orders: Vec<CFNumber> = want.domains.iter().map(|_| CFNumber::from(100i32)).collect();
        let pairs: Vec<(CFString, CFType)> = vec![
            (CFString::new("ServerAddresses"), CFArray::from_CFTypes(&servers).as_CFType()),
            (CFString::new("ServerPort"), CFNumber::from(want.port as i32).as_CFType()),
            (CFString::new("SupplementalMatchDomains"), CFArray::from_CFTypes(&domains).as_CFType()),
            (CFString::new("SupplementalMatchOrders"), CFArray::from_CFTypes(&orders).as_CFType()),
            (CFString::new("InterfaceName"), CFString::new("*").as_CFType()),
        ];
        let dict = CFDictionary::from_CFType_pairs(&pairs);
        let key = CFString::new(KEY);
        let ok = with_store(|store| unsafe {
            SCDynamicStoreRemoveValue(store, key.as_concrete_TypeRef());
            SCDynamicStoreAddTemporaryValue(store, key.as_concrete_TypeRef(), dict.as_CFTypeRef()) != 0
        })?;
        if !ok {
            anyhow::bail!("could not publish the supplemental resolver (needs root)");
        }
        *self.applied.lock() = Some(want);
        Ok(())
    }

    fn check(&self, plan: &InterceptPlan) -> anyhow::Result<Option<String>> {
        let want = Self::wanted(plan)?;
        if self.applied.lock().as_ref() != Some(&want) {
            return Ok(Some("domains changed".into()));
        }
        if !with_store(key_exists)? {
            return Ok(Some("supplemental resolver key disappeared (configd restart?)".into()));
        }
        Ok(None)
    }

    fn remove(&self) -> anyhow::Result<()> {
        let key = CFString::new(KEY);
        with_store(|store| unsafe { SCDynamicStoreRemoveValue(store, key.as_concrete_TypeRef()) })?;
        *self.applied.lock() = None;
        Ok(())
    }

    fn describe(&self) -> String {
        match self.applied.lock().as_ref() {
            Some(a) => format!(
                "supplemental resolvers for {} domain(s) → 127.0.0.1:{} (only routes the listed domains)",
                a.domains.len(),
                a.port
            ),
            None => "supplemental resolvers".into(),
        }
    }
}

/// Removes a leftover key (e.g. one written by `scutil` by hand); temporary keys vanish anyway.
pub fn cleanup() -> Vec<String> {
    let key = CFString::new(KEY);
    match with_store(|store| unsafe {
        let existed = key_exists(store);
        SCDynamicStoreRemoveValue(store, key.as_concrete_TypeRef());
        existed
    }) {
        Ok(true) => vec![format!("removed {KEY}")],
        _ => vec![],
    }
}
