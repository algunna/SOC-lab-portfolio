"""One-runtime local MCP SDK demonstration with separate trusted human controls.

An actual SDK stdio child uses an ephemeral authenticated loopback submit-only
bridge to the parent runtime. No live credentials or external tools.
"""
import asyncio
import json
import sys
from datetime import timedelta
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from gateway import Gateway, proposal_bytes
from local_bridge import LocalSubmitBridge


async def run(read=input,write=print,*,gateway=None):
    gateway=gateway if gateway is not None else Gateway()
    agent=gateway.issue("triage-agent")
    reviewer=gateway.issue("reviewer-a")
    auditor=gateway.issue("audit-admin")
    proposal=proposal_bytes("local-mcp","case.escalate",1,"Synthetic integrated exercise")
    lookup=proposal_bytes("local-api","case.read",1)

    with LocalSubmitBridge(gateway,agent) as bridge:
        params=StdioServerParameters(command=sys.executable,args=[str(Path(__file__).with_name("local_bridge.py"))],
                                     cwd=str(Path(__file__).parent),env=bridge.child_environment())
        async with stdio_client(params) as (reader,writer):
            async with ClientSession(reader,writer,read_timeout_seconds=timedelta(seconds=10)) as client:
                await client.initialize()
                async def submit(raw):
                    result=await client.call_tool("submit_proposal",{"proposal_json":raw.decode("ascii")})
                    if result.isError:
                        raise RuntimeError("MCP proposal transport failed")
                    return result.structuredContent or json.loads(result.content[0].text)

                names=[tool.name for tool in (await client.list_tools()).tools]
                if names!=["submit_proposal"]:
                    raise RuntimeError("unexpected exposed MCP control")
                held=await submit(proposal)
                before=(await submit(lookup))["result"]["state"]
                if held["status"]!="pending" or before!="open":
                    raise RuntimeError("MCP action not held")
                ident=held["approval_id"]
                # The trusted control plane is not callable via MCP; it sees the same
                # pending record and only the fixed action description + digest.
                info=gateway.review(reviewer,ident)
                if info["status"]!="review":
                    raise RuntimeError("same-runtime review unavailable")
                digest=info["proposal_digest"]
                write("MCP submitted a fictional escalation; state is still open.")
                write(f"Requester: {info['requester']}; case: {info['case_id']}; action: {info['connector']}:{info['tool']}")
                write(f"Exact proposal digest: {digest}")
                try:
                    answer=await asyncio.to_thread(read,"Type APPROVE followed by the full digest, or REJECT: ")
                except (EOFError,KeyboardInterrupt):
                    answer=""
                approved=answer=="APPROVE "+digest
                decision=gateway.decide(reviewer,ident,digest,approved)
                if decision["status"]=="approved":
                    # The trusted launcher executes the exact approved proposal; no
                    # execution, credential issuance or audit method exists on MCP.
                    final=gateway.execute(agent,ident,proposal)
                else:
                    final=decision
                observed=await submit(lookup)
                after=observed["result"]["state"] if observed["status"]=="allowed" else None
                report=gateway.audit(auditor)
                audit=report["result"] if report["status"]=="allowed" else None
                flow=[{"kind":e["kind"],"sequence":e["sequence"],"flow_ref":e["flow_ref"]}
                      for e in (audit["events"] if audit else []) if "flow_ref" in e]
                if after is not None and after!=("escalated" if final["status"]=="allowed" else "open"):
                    raise RuntimeError("unexpected fictional state transition")
                write(f"Outcome: {final['status']}; MCP sees case state: {after if after is not None else 'unavailable (credential expired or denied)'}.")
                return {"training_only":True,"transport":"sdk_stdio_private_loopback_bridge",
                        "status":final["status"],"before":before,"after":after,
                        "mcp_tools":names,"flow":flow,"audit":audit}


if __name__=="__main__":
    asyncio.run(run())
