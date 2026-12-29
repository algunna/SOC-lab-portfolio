"""Read/hold-only MCP stdio facade; identity bound by trusted local launcher, not request metadata."""
from mcp.server.fastmcp import FastMCP
from gateway import Gateway, MAX_WIRE, response

def create_server():
    gateway=Gateway()
    # The process exposes exactly one tool and is bound to a single synthetic agent.
    # Neither credentials nor a human review/execution endpoint are exported over MCP.
    agent_token=gateway.issue("triage-agent")
    server=FastMCP("synthetic-ai-security-gateway",log_level="ERROR")

    @server.tool()
    def submit_proposal(proposal_json: str) -> dict:
        """Submit a bounded synthetic proposal; high-risk actions are held, never executed by this facade."""
        # SDK has parsed the MCP envelope; bound the nested raw proposal before core parsing.
        try:
            raw=proposal_json.encode("utf-8")
        except UnicodeError:
            raw=b""
        if len(raw)>MAX_WIRE:
            raw=b""  # core emits fixed invalid_request audit code without retaining payload
        return gateway.submit(agent_token,raw)

    return server

if __name__=="__main__":
    create_server().run(transport="stdio")
