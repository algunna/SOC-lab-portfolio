"""Read/hold-only MCP facade; identity bound by trusted launcher, not request metadata."""
from mcp.server.fastmcp import FastMCP
from gateway import Gateway, MAX_WIRE, response


def create_proposal_server(submit, on_failure=None):
    """Trusted construction only; callable is never selected by a tool client."""
    server=FastMCP("synthetic-ai-security-gateway",log_level="ERROR")

    @server.tool()
    def submit_proposal(proposal_json: str) -> dict:
        """Submit a bounded synthetic proposal; high-risk actions are held, never executed by this facade."""
        # SDK parses the outer MCP envelope before our inner body cap.
        try:
            raw=proposal_json.encode("utf-8")
        except UnicodeError:
            raw=b""
        if len(raw)>MAX_WIRE:
            raw=b""
        try:
            return submit(raw)
        except Exception:
            # FastMCP would otherwise reflect exception text to a tool client.
            if on_failure is not None:
                try:
                    return on_failure()
                except Exception:
                    pass
            return response("denied","internal_error")
    return server


def create_server(gateway=None, agent_token=None):
    # Injection is a trusted launcher capability, not a protocol tool.
    if (gateway is None) != (agent_token is None):
        raise ValueError("provide both trusted runtime and agent credential or neither")
    if gateway is None:
        gateway=Gateway()
        agent_token=gateway.issue("triage-agent")
    with gateway._lock:
        principal=gateway._auth(agent_token)
        if principal is None or principal.actor!="triage-agent":
            raise ValueError("invalid trusted MCP principal")
    return create_proposal_server(lambda raw:gateway.submit(agent_token,raw),
                                  lambda:gateway.transport_failure(agent_token))


if __name__=="__main__":
    create_server().run(transport="stdio")
