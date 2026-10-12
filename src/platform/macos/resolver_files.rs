//! `/etc/resolver/<domain>` files (the classic macOS per-domain mechanism). Only files carrying
//! our marker are ever modified or removed.

use parking_lot::Mutex;

use crate::platform::{InterceptPlan, Interceptor};

const DIR: &str = "/etc/resolver";
const MARKER: &str = "# ItsAlwaysDNS";

fn content(port: u16) -> String {
    format!("{MARKER} (managed; removed automatically)\nnameserver 127.0.0.1\nport {port}\n")
}

fn safe_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
        && !d.starts_with('.')
}

fn ours() -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(DIR) else { return vec![] };
    rd.filter_map(|e| e.ok())
        .filter(|e| std::fs::read_to_string(e.path()).map(|t| t.starts_with(MARKER)).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

#[derive(Default)]
pub struct ResolverFiles {
    applied: Mutex<Option<(Vec<String>, u16)>>,
}

impl Interceptor for ResolverFiles {
    fn name(&self) -> &'static str {
        "resolver-files"
    }

    fn apply(&self, plan: &InterceptPlan) -> anyhow::Result<()> {
        let port = plan.listen_v4().map(|a| a.port()).ok_or_else(|| anyhow::anyhow!("needs a 127.0.0.1 listener"))?;
        std::fs::create_dir_all(DIR)?;
        let want: Vec<String> = plan.domains.iter().filter(|d| safe_domain(d)).cloned().collect();
        for d in &want {
            let path = format!("{DIR}/{d}");
            if let Ok(existing) = std::fs::read_to_string(&path)
                && !existing.starts_with(MARKER)
            {
                tracing::warn!("{path} exists and is not ours; leaving it alone");
                continue;
            }
            std::fs::write(&path, content(port))?;
        }
        for stale in ours().into_iter().filter(|f| !want.contains(f)) {
            let _ = std::fs::remove_file(format!("{DIR}/{stale}"));
        }
        *self.applied.lock() = Some((want, port));
        Ok(())
    }

    fn check(&self, plan: &InterceptPlan) -> anyhow::Result<Option<String>> {
        let port = plan.listen_v4().map(|a| a.port()).unwrap_or(0);
        let applied = self.applied.lock().clone();
        let Some((domains, applied_port)) = applied else { return Ok(Some("not applied".into())) };
        if applied_port != port
            || domains != plan.domains.iter().filter(|d| safe_domain(d)).cloned().collect::<Vec<_>>()
        {
            return Ok(Some("domains changed".into()));
        }
        for d in &domains {
            if std::fs::read_to_string(format!("{DIR}/{d}")).ok().as_deref() != Some(content(port).as_str()) {
                return Ok(Some(format!("{DIR}/{d} missing or changed")));
            }
        }
        Ok(None)
    }

    fn remove(&self) -> anyhow::Result<()> {
        cleanup();
        *self.applied.lock() = None;
        Ok(())
    }

    fn describe(&self) -> String {
        let n = self.applied.lock().as_ref().map(|(d, _)| d.len()).unwrap_or(0);
        format!("{n} file(s) in {DIR} (only routes the listed domains)")
    }
}

pub fn cleanup() -> Vec<String> {
    ours()
        .into_iter()
        .filter_map(|f| std::fs::remove_file(format!("{DIR}/{f}")).ok().map(|_| format!("removed {DIR}/{f}")))
        .collect()
}
