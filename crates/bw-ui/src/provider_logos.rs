// SPDX-License-Identifier: Apache-2.0

//! Embedded AI provider logos (LobeHub icon style) for the Agents & MCP control plane.

#[derive(Clone, Copy, Debug)]
pub struct ProviderMeta {
    pub id: &'static str,
    pub label: &'static str,
    pub subtitle: &'static str,
    pub accent: &'static str,
}

pub const PROVIDERS: [ProviderMeta; 8] = [
    ProviderMeta {
        id: "claude-code",
        label: "Claude Code",
        subtitle: "Anthropic CLI & MCP",
        accent: "#d97757",
    },
    ProviderMeta {
        id: "antigravity",
        label: "Antigravity",
        subtitle: "Google DeepMind Agent",
        accent: "#4285f4",
    },
    ProviderMeta {
        id: "cursor",
        label: "Cursor",
        subtitle: "AI Code Editor MCP",
        accent: "#0f172a",
    },
    ProviderMeta {
        id: "windsurf",
        label: "Windsurf",
        subtitle: "Cascade MCP Client",
        accent: "#00c49f",
    },
    ProviderMeta {
        id: "vscode",
        label: "VS Code",
        subtitle: "Copilot MCP Workspace",
        accent: "#007acc",
    },
    ProviderMeta {
        id: "codex",
        label: "Codex",
        subtitle: "OpenAI CLI & MCP",
        accent: "#10a37f",
    },
    ProviderMeta {
        id: "gemini-cli",
        label: "Gemini CLI",
        subtitle: "Google Gemini MCP",
        accent: "#6366f1",
    },
    ProviderMeta {
        id: "custom-mcp",
        label: "Custom MCP",
        subtitle: "HTTP/SSE or stdio JSON",
        accent: "#475569",
    },
];

pub fn provider_meta(id: &str) -> ProviderMeta {
    PROVIDERS
        .iter()
        .copied()
        .find(|p| p.id == id)
        .unwrap_or(PROVIDERS[7])
}

pub fn provider_logo_svg(provider: &str) -> &'static str {
    match provider {
        // LobeHub Anthropic / Claude starburst icon
        "claude-code" => {
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><rect width="24" height="24" rx="6" fill="#D97757"/><path fill="#fff" d="M12 4.2l1.15 4.78 3.63-3.35-2.06 4.46 4.86-.53-4.18 2.57 4.44 2.09-4.91-.08 2.46 4.25-3.92-3.01-.72 4.84-1.5-4.68-3.63 3.35 2.06-4.46-4.86.53 4.18-2.57-4.44-2.09 4.91.08-2.46-4.25 3.92 3.01L12 4.2z"/></svg>"##
        }
        // LobeHub Antigravity / Google DeepMind orbital icon
        "antigravity" => {
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><defs><linearGradient id="ag" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#4285F4"/><stop offset="50%" stop-color="#9B72CB"/><stop offset="100%" stop-color="#00C49F"/></linearGradient></defs><rect width="24" height="24" rx="6" fill="url(#ag)"/><path fill="#fff" d="M12 4.3c.65 0 1.24.38 1.52.97l4.65 10.02c.44.95-.25 2.04-1.3 2.04-.47 0-.91-.23-1.18-.62l-2.05-3.02a1.95 1.95 0 0 0-3.28 0l-2.05 3.02a1.43 1.43 0 0 1-1.18.62c-1.05 0-1.74-1.09-1.3-2.04L10.48 5.27c.28-.59.87-.97 1.52-.97z"/></svg>"##
        }
        // LobeHub Cursor 3D cube icon
        "cursor" => {
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><rect width="24" height="24" rx="6" fill="#0B0F19"/><path fill="#fff" d="M12 3.5L19.5 7.8v8.4L12 20.5l-7.5-4.3V7.8L12 3.5zm0 2.1L6.6 8.7l5.4 3.1 5.4-3.1L12 5.6zm.9 7.6v5l4.8-2.8v-5l-4.8 2.8z"/></svg>"##
        }
        // LobeHub Windsurf wave icon
        "windsurf" => {
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><rect width="24" height="24" rx="6" fill="#09B6A2"/><path fill="#fff" d="M17.8 6.4c-3.9.4-6.9 3.1-8.1 6.8-.5 1.5-1.7 2.6-3.2 2.9l-.7.1c1.1 1.4 2.9 2.2 4.8 2.2 4.1 0 7.4-3 8.1-7.1l.4-2.4c.1-1.4-.5-2.6-1.3-2.5z"/></svg>"##
        }
        // LobeHub VS Code ribbon icon
        "vscode" => {
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><rect width="24" height="24" rx="6" fill="#007ACC"/><path fill="#fff" d="M16.8 4.8L9.7 11.1 6.4 8.6 5 9.7 8 12l-3 2.3 1.4 1.1 3.3-2.5 7.1 6.3 2.2-1V5.8l-2.2-1zm-.4 3.5v7.4L12 12l4.4-3.7z"/></svg>"##
        }
        // LobeHub OpenAI / Codex knot icon
        "codex" => {
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><rect width="24" height="24" rx="6" fill="#10A37F"/><path fill="none" stroke="#fff" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" d="M12 5.2a3.4 3.4 0 0 1 3.2 2.3 3.4 3.4 0 0 1 2.7 4.7 3.4 3.4 0 0 1-1.7 4.9 3.4 3.4 0 0 1-5.8.7 3.4 3.4 0 0 1-4.9-1.7 3.4 3.4 0 0 1 .7-5.8A3.4 3.4 0 0 1 12 5.2zm0 4.1v5.4m-2.4-4 4.8 2.6m0-2.6-4.8 2.6"/></svg>"##
        }
        // LobeHub Google Gemini sparkle icon
        "gemini-cli" => {
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><defs><linearGradient id="gm" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#4285F4"/><stop offset="50%" stop-color="#8B5CF6"/><stop offset="100%" stop-color="#06B6D4"/></linearGradient></defs><rect width="24" height="24" rx="6" fill="url(#gm)"/><path fill="#fff" d="M12 4c.9 4.5 3.5 7.1 8 8-4.5.9-7.1 3.5-8 8-.9-4.5-3.5-7.1-8-8 4.5-.9 7.1-3.5 8-8z"/></svg>"##
        }
        // Model Context Protocol icon
        _ => {
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><rect width="24" height="24" rx="6" fill="#334155"/><path fill="none" stroke="#fff" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" d="M8.5 8.5L5 12l3.5 3.5m7-7L19 12l-3.5 3.5M13.5 6.5l-3 11"/></svg>"##
        }
    }
}

pub fn provider_logo_data_uri(provider: &str) -> String {
    use std::fmt::Write;
    let svg = provider_logo_svg(provider);
    let mut uri = String::with_capacity(svg.len() * 2);
    uri.push_str("data:image/svg+xml,");
    for byte in svg.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri
}

/// Generates a copy-pasteable MCP configuration snippet for a specific provider.
pub fn provider_mcp_snippet(
    provider: &str,
    agent_name: &str,
    raw_token: &str,
    port: u16,
) -> String {
    let endpoint = format!("http://127.0.0.1:{port}");
    match provider {
        "claude-code" => format!(
            "claude mcp add backwrite-{agent_name} -- npx -y @backwrite/mcp \\\n  --url {endpoint} \\\n  --token {raw_token} \\\n  --provider claude-code"
        ),
        "antigravity" => format!(
            "{{\n  \"mcpServers\": {{\n    \"backwrite-{agent_name}\": {{\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"@backwrite/mcp\"],\n      \"env\": {{\n        \"BACKWRITE_URL\": \"{endpoint}\",\n        \"BACKWRITE_AGENT_TOKEN\": \"{raw_token}\",\n        \"BACKWRITE_PROVIDER\": \"antigravity\"\n      }}\n    }}\n  }}\n}}"
        ),
        "codex" => format!(
            "codex mcp add backwrite-{agent_name} -- npx -y @backwrite/mcp --url {endpoint} --token {raw_token} --provider codex"
        ),
        "gemini-cli" => format!(
            "gemini mcp add backwrite-{agent_name} npx -y @backwrite/mcp --url {endpoint} --token {raw_token} --provider gemini-cli"
        ),
        _ => format!(
            "{{\n  \"mcpServers\": {{\n    \"backwrite-{agent_name}\": {{\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"@backwrite/mcp\"],\n      \"env\": {{\n        \"BACKWRITE_URL\": \"{endpoint}\",\n        \"BACKWRITE_AGENT_TOKEN\": \"{raw_token}\",\n        \"BACKWRITE_PROVIDER\": \"{provider}\"\n      }}\n    }}\n  }}\n}}"
        ),
    }
}
