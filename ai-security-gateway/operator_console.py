"""Private terminal demonstration of explicit human review; no MCP client controls this console."""
from gateway import Gateway, proposal_bytes

def run(read=input,write=print):
    g=Gateway()
    agent=g.issue("triage-agent")
    reviewer=g.issue("reviewer-a")
    request=proposal_bytes("local-mcp","case.escalate",1,"Synthetic exercise")
    held=g.submit(agent,request)
    if held["status"]!="pending":
        raise RuntimeError("proposal not held")
    ident=held["approval_id"]
    info=g.review(reviewer,ident)
    if info["status"]!="review":
        raise RuntimeError("review unavailable")
    digest=info["proposal_digest"]
    write("Synthetic high-risk proposal held for human review.")
    write(f"Requester: {info['requester']}; case: {info['case_id']}; action: {info['connector']}:{info['tool']}")
    write("No external service will be contacted. Only an in-memory fictional case changes.")
    write(f"Exact proposal digest: {digest}")
    try:
        choice=read("Type APPROVE followed by the full digest to authorize, or REJECT: ")
    except (EOFError,KeyboardInterrupt):
        choice=""
    if choice != "APPROVE "+digest:
        result=g.decide(reviewer,ident,digest,False)
        write("Not approved. No case state changed.")
        return result
    grant=g.decide(reviewer,ident,digest,True)
    if grant["status"]!="approved":
        write("Approval denied or expired. No case state changed.")
        return grant
    result=g.execute(agent,ident,request)
    write("Synthetic escalation executed." if result["status"]=="allowed" else "Execution denied.")
    return result

if __name__=="__main__":
    run()
