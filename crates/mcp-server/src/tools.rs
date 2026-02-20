use rmcp::{
    handler::server::{tool::ToolRouter, wrapper::Parameters},
    model::*,
    tool, tool_handler, tool_router, ServerHandler,
};
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EchoInput {
    /// The message to echo back
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct McpServer {
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl McpServer {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "Echo the input message back")]
    async fn echo(&self, Parameters(input): Parameters<EchoInput>) -> String {
        format!("Echo: {}", input.message)
    }

    #[tool(description = "Get server information")]
    async fn server_info(&self) -> String {
        format!("mcp-https-cognito v{}", env!("CARGO_PKG_VERSION"))
    }
}

#[tool_handler]
impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            protocol_version: ProtocolVersion::V_2025_03_26,
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            server_info: Implementation::from_build_env(),
            instructions: Some(
                "Authenticated MCP server running on AWS Lambda with Cognito OAuth 2.1".into(),
            ),
        }
    }
}
