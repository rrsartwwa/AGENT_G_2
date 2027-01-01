use crate::models::Identity;

pub fn is_valid_tool_name(tool: &str) -> bool {
    let bytes = tool.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    first_ok
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    default_allow: bool,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new(false)
    }
}

pub const HARD_DENIED_TOOLS: [&str; 3] = ["kubernetes.delete", "secrets.read", "production.deploy"];

impl PolicyEngine {
    pub fn new(default_allow: bool) -> Self {
        Self { default_allow }
    }

    /// Authoritative static pre-check executed before database `tenant_tool_policies` lookup.
    /// Hard denylist has absolute precedence over any database row.
    pub fn decide_precheck(
        &self,
        identity: &Identity,
        tool: &str,
    ) -> (PolicyDecision, &'static str) {
        if !is_valid_tool_name(tool) {
            return (PolicyDecision::Deny, "invalid-tool-name");
        }
        if HARD_DENIED_TOOLS.contains(&tool) {
            return (PolicyDecision::Deny, "denied-tool");
        }

        let required = format!("tool:{tool}");
        if !identity.permissions.iter().any(|p| p == &required) {
            return (PolicyDecision::Deny, "missing-tool-permission");
        }

        (PolicyDecision::Allow, "precheck-passed")
    }

    /// Fallback policy evaluation used exclusively for in-memory `MemoryGatewayStore` unit tests.
    /// Persistent PostgreSQL deployments enforce `tenant_tool_policies` fail-closed in the store.
    pub fn decide(&self, identity: &Identity, tool: &str) -> (PolicyDecision, &'static str) {
        let (pre, reason) = self.decide_precheck(identity, tool);
        if pre != PolicyDecision::Allow {
            return (pre, reason);
        }

        if self.default_allow
            || matches!(
                tool,
                "repository.read" | "repository.create_pr" | "math.add" | "external.webhook"
            )
        {
            (PolicyDecision::Allow, "allowlisted-tool")
        } else {
            (PolicyDecision::Deny, "tool-not-allowlisted")
        }
    }
}
